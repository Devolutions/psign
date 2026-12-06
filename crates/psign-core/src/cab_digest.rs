//! Windows CAB Authenticode digest (`WINTRUST.DLL` SIP for `.cab`) vs PKCS#7 indirect digest.
//!
//! Algorithm follows **osslsigncode** [`cab.c`](https://github.com/mtrojnar/osslsigncode/blob/master/cab.c)
//! (`cab_digest_calc` / `cab_ctx_get`): MSCF header with selective fields, optional chained-cabinet
//! name strings, `CFFOLDER` table, then raw cabinet bytes up to the PKCS#7 blob.

use super::pe_digest::PeAuthenticodeHashKind;
use anyhow::{Result, anyhow};
use digest::Digest;
use std::path::Path;

const FLAG_PREV_CABINET: u16 = 0x0001;
const FLAG_NEXT_CABINET: u16 = 0x0002;
const FLAG_RESERVE_PRESENT: u16 = 0x0004;

const AB_RESERVE_EXPECTED: u32 = 0x0010_0000;
const SIGNED_HEADER_EXTRA: u32 = 20;

/// Parsed CAB layout relevant to Authenticode hashing (see osslsigncode `CAB_CTX`).
#[derive(Clone, Debug)]
pub struct CabCtx {
    pub header_size: u32,
    pub sigpos: u32,
    pub siglen: u32,
    pub fileend: u32,
    pub flags: u16,
}

enum RunningHasher {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl RunningHasher {
    fn new(kind: PeAuthenticodeHashKind) -> Self {
        match kind {
            PeAuthenticodeHashKind::Sha1 => Self::Sha1(sha1::Sha1::new()),
            PeAuthenticodeHashKind::Sha256 => Self::Sha256(sha2::Sha256::new()),
            PeAuthenticodeHashKind::Sha384 => Self::Sha384(sha2::Sha384::new()),
            PeAuthenticodeHashKind::Sha512 => Self::Sha512(sha2::Sha512::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(h) => Digest::update(h, bytes),
            Self::Sha256(h) => Digest::update(h, bytes),
            Self::Sha384(h) => Digest::update(h, bytes),
            Self::Sha512(h) => Digest::update(h, bytes),
        }
    }

    fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha1(h) => Digest::finalize(h).to_vec(),
            Self::Sha256(h) => Digest::finalize(h).to_vec(),
            Self::Sha384(h) => Digest::finalize(h).to_vec(),
            Self::Sha512(h) => Digest::finalize(h).to_vec(),
        }
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    buf.get(off..off + 2)
        .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| anyhow!("read past end at {off}"))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| anyhow!("read past end at {off}"))
}

fn write_u16_le(buf: &mut [u8], off: usize, value: u16) -> Result<()> {
    let dst = buf
        .get_mut(off..off + 2)
        .ok_or_else(|| anyhow!("write past end at {off}"))?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn write_u32_le(buf: &mut [u8], off: usize, value: u32) -> Result<()> {
    let dst = buf
        .get_mut(off..off + 4)
        .ok_or_else(|| anyhow!("write past end at {off}"))?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn checked_u32_add(a: u32, b: u32, what: &str) -> Result<u32> {
    a.checked_add(b)
        .ok_or_else(|| anyhow!("{what} exceeds CAB u32 range"))
}

fn skip_cab_sz(data: &[u8], mut idx: usize) -> Result<usize> {
    while idx < data.len() {
        let b = data[idx];
        idx += 1;
        if b == 0 {
            return Ok(idx);
        }
    }
    Err(anyhow!("truncated CAB sz field"))
}

fn cffolder_table_offset(data: &[u8], flags: u16) -> Result<usize> {
    let mut idx = 36usize;
    if flags & FLAG_PREV_CABINET != 0 {
        return Err(anyhow!(
            "multivolume CAB (FLAG_PREV_CABINET) is unsupported for portable signing"
        ));
    }
    if flags & FLAG_NEXT_CABINET != 0 {
        idx = skip_cab_sz(data, idx)?;
        idx = skip_cab_sz(data, idx)?;
    }
    Ok(idx)
}

/// Validate CAB layout and signature extents (osslsigncode `cab_ctx_get`).
pub fn parse_cab_context(data: &[u8]) -> Result<CabCtx> {
    if data.len() < 44 {
        return Err(anyhow!("CAB file too short"));
    }
    if &data[0..4] != b"MSCF" {
        return Err(anyhow!("not a CAB file (missing MSCF signature)"));
    }
    if read_u32_le(data, 4)? != 0 {
        return Err(anyhow!("CAB reserved1 must be zero"));
    }

    let flags = read_u16_le(data, 30)?;
    if flags & FLAG_PREV_CABINET != 0 {
        return Err(anyhow!(
            "multivolume CAB (FLAG_PREV_CABINET) is unsupported for Rust SIP digest"
        ));
    }

    let fileend = u32::try_from(data.len()).map_err(|_| anyhow!("CAB file too large"))?;
    let mut header_size = 0u32;
    let mut sigpos = 0u32;
    let mut siglen = 0u32;

    if flags & FLAG_RESERVE_PRESENT != 0 {
        header_size = read_u32_le(data, 36)?;
        if header_size != SIGNED_HEADER_EXTRA {
            return Err(anyhow!(
                "unsupported CAB additional header size {header_size} (expected {SIGNED_HEADER_EXTRA})"
            ));
        }
        let ab_reserved = read_u32_le(data, 40)?;
        if ab_reserved != AB_RESERVE_EXPECTED {
            return Err(anyhow!(
                "unexpected CAB abReserve value 0x{ab_reserved:08x} (expected 0x00100000)"
            ));
        }
        sigpos = read_u32_le(data, 44)?;
        siglen = read_u32_le(data, 48)?;
        if (sigpos > 0 && siglen == 0) || (sigpos == 0 && siglen > 0) {
            return Err(anyhow!("corrupt CAB signature extent (sigpos/siglen)"));
        }
        if sigpos < fileend && sigpos.saturating_add(siglen) != fileend {
            return Err(anyhow!(
                "CAB signature extent does not match file size (sigpos={sigpos}, siglen={siglen}, file={fileend})"
            ));
        }
        if sigpos >= fileend {
            return Err(anyhow!("CAB sigpos past end of file"));
        }
    }

    Ok(CabCtx {
        header_size,
        sigpos,
        siglen,
        fileend,
        flags,
    })
}

/// Add the Authenticode reserve header required before appending a CAB PKCS#7 signature.
///
/// This intentionally supports only unsigned, single-volume CABs with no pre-existing reserve area.
/// It updates header offsets that are shifted by the new 24-byte CAB reserve block and leaves
/// the caller to append the PKCS#7 blob at the returned `sigpos`.
pub fn prepare_unsigned_cab_for_authenticode_signature(
    data: &[u8],
    signature_len: usize,
) -> Result<Vec<u8>> {
    let ctx = parse_cab_context(data)?;
    if ctx.flags & FLAG_RESERVE_PRESENT != 0 {
        return Err(anyhow!(
            "CAB already has a reserve header; replacing CAB signatures is not implemented"
        ));
    }
    if ctx.sigpos != 0 || ctx.siglen != 0 {
        return Err(anyhow!("CAB already has an embedded signature"));
    }
    let signature_len =
        u32::try_from(signature_len).map_err(|_| anyhow!("CAB signature too large"))?;
    let original_len = u32::try_from(data.len()).map_err(|_| anyhow!("CAB file too large"))?;
    let sigpos = checked_u32_add(original_len, 24, "signed CAB header")?;
    let _ = checked_u32_add(sigpos, signature_len, "signed CAB total size")?;
    let original_cb_cabinet = read_u32_le(data, 8)?;
    if original_cb_cabinet != original_len {
        return Err(anyhow!(
            "unsupported CAB cbCabinet {} (expected unsigned file size {})",
            original_cb_cabinet,
            original_len
        ));
    }
    let original_coff_files = read_u32_le(data, 16)?;
    if original_coff_files > original_len {
        return Err(anyhow!(
            "CAB coffFiles {} exceeds file size {}",
            original_coff_files,
            original_len
        ));
    }
    let folder_count = read_u16_le(data, 26)? as usize;
    let original_folder_table = cffolder_table_offset(data, ctx.flags)?;
    let original_coff_files_usize =
        usize::try_from(original_coff_files).map_err(|_| anyhow!("coffFiles"))?;
    let folder_table_end = original_folder_table
        .checked_add(folder_count.saturating_mul(8))
        .ok_or_else(|| anyhow!("CFFOLDER table overflow"))?;
    if folder_table_end > original_coff_files_usize {
        return Err(anyhow!(
            "CFFOLDER table extends past coffFiles (end={folder_table_end}, coffFiles={original_coff_files_usize})"
        ));
    }

    let mut out = Vec::with_capacity(
        usize::try_from(sigpos)
            .unwrap_or(usize::MAX)
            .saturating_add(signature_len as usize),
    );
    out.extend_from_slice(&data[..36]);
    out.extend_from_slice(&[
        0x14, 0x00, 0x00, 0x00, // cbCFHeader=20, cbCFFolder=0, cbCFData=0
        0x00, 0x00, 0x10, 0x00, // abReserve=0x00100000 (Authenticode CAB signature block)
        0x00, 0x00, 0x00, 0x00, // sigpos
        0x00, 0x00, 0x00, 0x00, // siglen
        0x00, 0x00, 0x00, 0x00, // reserved
        0x00, 0x00, 0x00, 0x00, // reserved
    ]);
    out.extend_from_slice(&data[36..]);

    let new_flags = ctx.flags | FLAG_RESERVE_PRESENT;
    write_u32_le(&mut out, 8, sigpos)?;
    write_u32_le(
        &mut out,
        16,
        checked_u32_add(original_coff_files, 24, "coffFiles")?,
    )?;
    write_u16_le(&mut out, 30, new_flags)?;
    write_u32_le(&mut out, 44, sigpos)?;
    write_u32_le(&mut out, 48, signature_len)?;

    let new_folder_table = original_folder_table
        .checked_add(24)
        .ok_or_else(|| anyhow!("CFFOLDER table offset overflow"))?;
    for folder_index in 0..folder_count {
        let entry = new_folder_table + folder_index * 8;
        let coff_cab_start = read_u32_le(&out, entry)?;
        write_u32_le(
            &mut out,
            entry,
            checked_u32_add(coff_cab_start, 24, "CFFOLDER coffCabStart")?,
        )?;
    }

    Ok(out)
}

/// Remove an embedded Authenticode signature and its 20-byte reserve header from a CAB, giving the
/// unsigned layout (header offsets shifted back by 24 bytes). An unsigned CAB is returned as-is.
///
/// Only the Authenticode reserve shape (`cbCFHeader = 20`, no per-folder or per-data reserve) is
/// accepted; other reserve layouts are rejected rather than rewritten.
pub fn cab_strip_authenticode_signature(data: &[u8]) -> Result<Vec<u8>> {
    let ctx = parse_cab_context(data)?;
    if ctx.flags & FLAG_RESERVE_PRESENT == 0 {
        return Ok(data.to_vec());
    }
    if data.get(38..40) != Some(&[0, 0][..]) {
        return Err(anyhow!(
            "CAB has per-folder or per-data reserve bytes; replacing its signature is not supported"
        ));
    }
    let body_end = if ctx.sigpos != 0 {
        usize::try_from(ctx.sigpos).map_err(|_| anyhow!("sigpos"))?
    } else {
        data.len()
    };
    let cb_cabinet = read_u32_le(data, 8)? as usize;
    if ctx.sigpos != 0 && cb_cabinet != body_end {
        return Err(anyhow!(
            "signed CAB cbCabinet {cb_cabinet} does not match signature offset {body_end}"
        ));
    }
    if body_end < 60 {
        return Err(anyhow!("signed CAB is shorter than its reserve header"));
    }
    let mut out = Vec::with_capacity(body_end - 24);
    out.extend_from_slice(&data[..36]);
    out.extend_from_slice(&data[60..body_end]);
    let unsigned_len = u32::try_from(out.len()).map_err(|_| anyhow!("CAB file too large"))?;
    let flags = ctx.flags & !FLAG_RESERVE_PRESENT;
    write_u32_le(&mut out, 8, unsigned_len)?;
    let coff_files = read_u32_le(&out, 16)?
        .checked_sub(24)
        .ok_or_else(|| anyhow!("signed CAB coffFiles precedes its reserve header"))?;
    write_u32_le(&mut out, 16, coff_files)?;
    write_u16_le(&mut out, 30, flags)?;
    let folder_count = read_u16_le(&out, 26)? as usize;
    let folder_table = cffolder_table_offset(&out, flags)?;
    let coff_files_usize = usize::try_from(coff_files).map_err(|_| anyhow!("coffFiles"))?;
    let folder_table_end = folder_table
        .checked_add(folder_count.saturating_mul(8))
        .ok_or_else(|| anyhow!("CFFOLDER table overflow"))?;
    if folder_table_end > coff_files_usize || folder_table_end > out.len() {
        return Err(anyhow!(
            "signed CAB CFFOLDER table extends past coffFiles (end={folder_table_end}, coffFiles={coff_files_usize})"
        ));
    }
    for folder_index in 0..folder_count {
        let entry = folder_table + folder_index * 8;
        let coff_cab_start = read_u32_le(&out, entry)?
            .checked_sub(24)
            .ok_or_else(|| anyhow!("signed CAB CFFOLDER offset precedes its reserve header"))?;
        write_u32_le(&mut out, entry, coff_cab_start)?;
    }
    Ok(out)
}

/// Length of the CAB signature area for a PKCS#7 blob: Windows CAB SIP signing zero-pads the
/// PKCS#7 to an 8-byte boundary and records the padded size in the reserve header.
pub fn cab_signature_area_len(pkcs7_len: usize) -> usize {
    pkcs7_len.div_ceil(8).saturating_mul(8)
}

/// Strip any existing signature, add the Authenticode reserve header, and append a PKCS#7
/// Authenticode signature blob (zero-padded like Windows CAB SIP signing).
pub fn cab_append_authenticode_pkcs7_signature(data: &[u8], pkcs7: &[u8]) -> Result<Vec<u8>> {
    if pkcs7.is_empty() {
        return Err(anyhow!("CAB PKCS#7 signature must not be empty"));
    }
    let unsigned = cab_strip_authenticode_signature(data)?;
    let area = pkcs7
        .len()
        .checked_add(7)
        .map(|n| (n / 8) * 8)
        .ok_or_else(|| anyhow!("CAB signature too large"))?;
    let mut out = prepare_unsigned_cab_for_authenticode_signature(&unsigned, area)?;
    out.extend_from_slice(pkcs7);
    out.resize(out.len() + (area - pkcs7.len()), 0);
    Ok(out)
}

/// Signature offset (`sigpos`, also the signed `cbCabinet`) the CAB will have once signed.
pub fn cab_signature_offset_for_signing(cab: &[u8]) -> Result<u32> {
    let unsigned = cab_strip_authenticode_signature(cab)?;
    let len = u32::try_from(unsigned.len()).map_err(|_| anyhow!("CAB file too large"))?;
    checked_u32_add(len, 24, "signed CAB header")
}

/// Check the signature-offset digest a Windows-style CAB `SpcLink` carries against the CAB's
/// actual `sigpos`. Signatures without that serialized object (legacy `SpcLink`) pass.
pub fn verify_cab_signature_offset_digest(
    pkcs7_der: &[u8],
    sigpos: u32,
    kind: PeAuthenticodeHashKind,
) -> Result<()> {
    let sd = crate::pkcs7::parse_pkcs7_signed_data_der(pkcs7_der)?;
    let indirect = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("CAB SignedData missing encapsulated content"))?
        .decode_as::<crate::pkcs7::SpcIndirectDataContent>()
        .map_err(|e| anyhow!("CAB SpcIndirectDataContent: {e}"))?;
    let Some(embedded) = crate::pkcs7::cab_spc_link_signature_offset_digest(&indirect)? else {
        return Ok(());
    };
    let mut hasher = RunningHasher::new(kind);
    hasher.update(&sigpos.to_le_bytes());
    if hasher.finalize() != embedded {
        return Err(anyhow!(
            "CAB SpcLink signature-offset digest does not match the signature offset {sigpos} (Windows reports a hash mismatch)"
        ));
    }
    Ok(())
}

/// Compute the CAB Authenticode digest over the post-reserve, pre-signature byte layout.
///
/// An existing signature is ignored (the digest is that of the re-signed layout).
pub fn cab_authenticode_digest_for_signing(
    cab: &[u8],
    kind: PeAuthenticodeHashKind,
) -> Result<Vec<u8>> {
    let unsigned_cab = cab_strip_authenticode_signature(cab)?;
    let prepared = prepare_unsigned_cab_for_authenticode_signature(&unsigned_cab, 0)?;
    let sigpos = u32::try_from(prepared.len()).map_err(|_| anyhow!("CAB file too large"))?;
    let flags = read_u16_le(&prepared, 30)?;
    let ctx = CabCtx {
        header_size: SIGNED_HEADER_EXTRA,
        sigpos,
        siglen: 0,
        fileend: sigpos,
        flags,
    };
    compute_cab_authenticode_digest(&prepared, &ctx, kind)
}

fn hash_sz_field(
    hasher: &mut RunningHasher,
    data: &[u8],
    mut idx: usize,
    fileend: usize,
) -> Result<usize> {
    while idx < fileend {
        let b = data[idx];
        hasher.update(&[b]);
        idx += 1;
        if b == 0 {
            return Ok(idx);
        }
    }
    Err(anyhow!("truncated CAB sz field"))
}

/// Recompute the CAB image digest (`cab_digest_calc`).
pub fn compute_cab_authenticode_digest(
    data: &[u8],
    ctx: &CabCtx,
    kind: PeAuthenticodeHashKind,
) -> Result<Vec<u8>> {
    let mut hasher = RunningHasher::new(kind);
    let fileend = usize::try_from(ctx.fileend).map_err(|_| anyhow!("file end"))?;

    hasher.update(&data[0..4]);

    if ctx.sigpos != 0 {
        let sigpos = usize::try_from(ctx.sigpos).map_err(|_| anyhow!("sigpos"))?;
        let coff_files = read_u32_le(data, 16)? as usize;
        let nfolders = read_u16_le(data, 26)? as usize;
        let flags = read_u16_le(data, 30)?;

        hasher.update(&data[8..16]);
        hasher.update(&data[16..20]);
        hasher.update(&data[20..26]);
        hasher.update(&data[26..28]);
        hasher.update(&data[28..30]);
        hasher.update(&data[30..32]);
        hasher.update(&data[32..34]);
        hasher.update(&data[56..60]);

        let mut idx = 60usize;
        if flags & FLAG_NEXT_CABINET != 0 {
            idx = hash_sz_field(&mut hasher, data, idx, sigpos)?;
            idx = hash_sz_field(&mut hasher, data, idx, sigpos)?;
        }

        let mut remaining = nfolders;
        while remaining > 0 && idx < sigpos {
            let end = idx
                .checked_add(8)
                .ok_or_else(|| anyhow!("folder table overflow"))?;
            if end > sigpos {
                return Err(anyhow!("CFFOLDER entries overflow signature offset"));
            }
            hasher.update(&data[idx..end]);
            idx = end;
            remaining -= 1;
        }
        if remaining != 0 {
            return Err(anyhow!("truncated CFFOLDER table"));
        }
        if idx != coff_files {
            return Err(anyhow!(
                "corrupt CAB coffFiles: expected header to end at 0x{coff_files:x}, got 0x{idx:x}"
            ));
        }
        if sigpos > fileend {
            return Err(anyhow!("sigpos past file"));
        }
        hasher.update(&data[idx..sigpos]);
    } else {
        hasher.update(&data[8..fileend]);
    }

    Ok(hasher.finalize())
}

/// **RS256** prehash (**SHA-256** over authenticated **`signedAttrs`**) from embedded CAB PKCS#7.
///
/// Same contract as [`crate::pkcs7::signed_data_rsa_sha256_signer_prehash_digest`] on the tail
/// **`SignedData`** extracted by [`cab_signature_pkcs7_der`] (Azure Key Vault **`keys/sign`** input for
/// **RSA SHA-256** re-signing of **`SignerInfo`**).
pub fn cab_rsa_sha256_signer_prehash_digest(data: &[u8], signer_index: usize) -> Result<Vec<u8>> {
    let pkcs7 = cab_signature_pkcs7_der(data)?;
    let sd = crate::pkcs7::parse_pkcs7_signed_data_der(pkcs7)?;
    crate::pkcs7::signed_data_rsa_sha256_signer_prehash_digest(&sd, signer_index)
}

/// PKCS#7 `SignedData` bytes embedded at the tail of a signed CAB (`sigpos`..`sigpos+siglen`).
pub fn cab_signature_pkcs7_der(data: &[u8]) -> Result<&[u8]> {
    let ctx = parse_cab_context(data)?;
    if ctx.header_size != SIGNED_HEADER_EXTRA || ctx.sigpos == 0 || ctx.siglen == 0 {
        return Err(anyhow!(
            "CAB has no embedded Authenticode signature (expected reserve header + PKCS#7)"
        ));
    }
    let sig_start = usize::try_from(ctx.sigpos).map_err(|_| anyhow!("sigpos"))?;
    let sig_end = sig_start
        .checked_add(ctx.siglen as usize)
        .ok_or_else(|| anyhow!("signature extent overflow"))?;
    data.get(sig_start..sig_end)
        .ok_or_else(|| anyhow!("PKCS#7 extent out of range"))
}

/// PKCS#7 indirect digest vs osslsigncode-style CAB hash (`cab_verify_digests`).
pub fn verify_cab_digest_consistency(path: &Path) -> Result<()> {
    let data = std::fs::read(path)?;
    let ctx = parse_cab_context(&data)?;

    if ctx.header_size != SIGNED_HEADER_EXTRA || ctx.sigpos == 0 || ctx.siglen == 0 {
        return Err(anyhow!(
            "CAB has no embedded Authenticode signature (expected 20-byte reserve header + PKCS#7)"
        ));
    }
    let pkcs7 = cab_signature_pkcs7_der(&data)?;

    let (kind, embedded) = crate::pkcs7::spc_indirect_digest_and_kind(pkcs7)
        .map_err(|e| anyhow!("CAB PKCS#7 parse failed: {e}"))?;

    let computed = compute_cab_authenticode_digest(&data, &ctx, kind)?;
    if computed.as_slice() != embedded.as_slice() {
        return Err(anyhow!(
            "CAB Authenticode digest mismatch (Rust SIP vs PKCS#7 indirect digest)"
        ));
    }
    verify_cab_signature_offset_digest(pkcs7, ctx.sigpos, kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use authenticode::AuthenticodeSignature;

    fn unsigned_sample_cab() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/generated-unsigned/cab/sample.cab"
        ))
        .expect("read unsigned sample.cab")
    }

    #[test]
    fn signature_area_is_padded_to_eight_bytes() {
        assert_eq!(cab_signature_area_len(0), 0);
        assert_eq!(cab_signature_area_len(1), 8);
        assert_eq!(cab_signature_area_len(8), 8);
        assert_eq!(cab_signature_area_len(13), 16);
    }

    #[test]
    fn append_strips_previous_signature_and_pads_pkcs7() {
        let unsigned = unsigned_sample_cab();
        let offset = cab_signature_offset_for_signing(&unsigned).expect("offset");
        assert_eq!(offset as usize, unsigned.len() + 24);

        let once = cab_append_authenticode_pkcs7_signature(&unsigned, &[0xAB; 13]).expect("sign");
        let ctx = parse_cab_context(&once).expect("parse signed");
        assert_eq!(ctx.sigpos, offset);
        assert_eq!(ctx.siglen, 16);
        assert_eq!(once.len(), offset as usize + 16);
        assert_eq!(&once[offset as usize..offset as usize + 13], &[0xAB; 13]);
        assert_eq!(&once[offset as usize + 13..], &[0; 3]);
        assert_eq!(cab_strip_authenticode_signature(&once).unwrap(), unsigned);
        assert_eq!(cab_signature_offset_for_signing(&once).unwrap(), offset);

        let twice = cab_append_authenticode_pkcs7_signature(&once, &[0xCD; 21]).expect("re-sign");
        let ctx = parse_cab_context(&twice).expect("parse re-signed");
        assert_eq!((ctx.sigpos, ctx.siglen), (offset, 24));
        assert_eq!(cab_strip_authenticode_signature(&twice).unwrap(), unsigned);
        for kind in [
            PeAuthenticodeHashKind::Sha256,
            PeAuthenticodeHashKind::Sha384,
        ] {
            assert_eq!(
                cab_authenticode_digest_for_signing(&twice, kind).unwrap(),
                cab_authenticode_digest_for_signing(&unsigned, kind).unwrap()
            );
        }
    }

    #[test]
    fn rejects_non_mscf() {
        let buf = vec![0u8; 64];
        assert!(parse_cab_context(&buf).is_err());
    }

    #[test]
    fn unsigned_minimal_digest_stable() {
        let mut data = vec![0u8; 48];
        data[0..4].copy_from_slice(b"MSCF");
        data[8..12].copy_from_slice(&100u32.to_le_bytes());
        let ctx = parse_cab_context(&data).expect("parse");
        assert_eq!(ctx.sigpos, 0);
        let h =
            compute_cab_authenticode_digest(&data, &ctx, PeAuthenticodeHashKind::Sha256).unwrap();
        assert_eq!(h.len(), 32);
    }

    #[test]
    fn cab_rsa_sha256_signer_prehash_digest_errors_when_unsigned() {
        let mut data = vec![0u8; 48];
        data[0..4].copy_from_slice(b"MSCF");
        data[8..12].copy_from_slice(&100u32.to_le_bytes());
        assert!(cab_rsa_sha256_signer_prehash_digest(&data, 0).is_err());
    }

    #[test]
    fn cab_rsa_sha256_signer_prehash_matches_direct_signer_on_tiny_signed_fixture() {
        let bytes =
            include_bytes!("../../../tests/fixtures/cab-authenticode-upstream/tiny-signed.cab");
        let pkcs7 = cab_signature_pkcs7_der(bytes).expect("cab pkcs7");
        let sd = crate::pkcs7::parse_pkcs7_signed_data_der(pkcs7).expect("SignedData");
        let si = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
        let direct = crate::pkcs7::signer_info_sha256_digest_over_signed_attrs(si).expect("direct");
        let via_cab = cab_rsa_sha256_signer_prehash_digest(bytes, 0).expect("cab helper");
        assert_eq!(direct, via_cab);
    }

    #[test]
    fn tiny_signed_cab_signed_data_embedded_certificate_count() {
        let bytes =
            include_bytes!("../../../tests/fixtures/cab-authenticode-upstream/tiny-signed.cab");
        let pkcs7 = cab_signature_pkcs7_der(bytes).expect("cab pkcs7");
        let sd = crate::pkcs7::parse_pkcs7_signed_data_der(pkcs7).expect("SignedData");
        let n = sd.certificates.as_ref().map(|s| s.0.len()).unwrap_or(0);
        assert_eq!(
            n, 1,
            "fixture embeds signer cert only (CAB chain completes via anchors)"
        );
    }

    #[test]
    fn tiny_signed_cab_spc_indirect_digest_matches_authenticode_rs_digest() {
        let bytes =
            include_bytes!("../../../tests/fixtures/cab-authenticode-upstream/tiny-signed.cab");
        let pkcs7 = cab_signature_pkcs7_der(bytes).expect("cab pkcs7");
        let sig = AuthenticodeSignature::from_bytes(pkcs7).expect("authenticode-rs");
        let sd = crate::pkcs7::parse_pkcs7_signed_data_der(pkcs7).expect("SignedData");
        let indirect = crate::pkcs7::signed_data_spc_indirect_message_digest_octets(&sd)
            .expect("SpcIndirectData digest");
        assert_eq!(indirect.as_slice(), sig.digest());
    }
}
