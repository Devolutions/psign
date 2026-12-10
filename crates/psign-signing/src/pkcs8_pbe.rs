//! Password-based encryption of PKCS#8 `EncryptedPrivateKeyInfo` (PKCS#12 `pkcs8ShroudedKeyBag`).
//!
//! picky decrypts shrouded key bags itself but only hands back keys it can model, and its decryptor is
//! crate-private, so ML-DSA keys inside PFX files are decrypted (and, for test PKI output, encrypted)
//! here. Supported schemes are the ones Windows, OpenSSL, and .NET write:
//!
//! * PBES2 (RFC 8018) with PBKDF2 (`hmacWithSHA1/256/384/512`) and AES-128/192/256-CBC or
//!   DES-EDE3-CBC;
//! * PKCS#12 `pbeWithSHAAnd3-KeyTripleDES-CBC` (RFC 7292 Appendix B KDF, BMPString password).

use aes::cipher::{BlockDecryptMut as _, BlockEncryptMut as _, KeyIvInit as _};
use anyhow::{Result, anyhow, bail};
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode as _, Encode as _, Sequence};
use sha1::Digest as _;
use x509_cert::spki::AlgorithmIdentifierOwned;
use zeroize::Zeroizing;

const OID_PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const OID_PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const OID_HMAC_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.7");
const OID_HMAC_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const OID_HMAC_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.10");
const OID_HMAC_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.11");
const OID_AES128_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
const OID_AES192_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
const OID_AES256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const OID_DES_EDE3_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.3.7");
const OID_PKCS12_PBE_SHA1_3DES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.3");
const OID_PKCS12_PBE_SHA1_2DES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.4");

/// PBKDF2 iteration count for written PFX key bags (picky's PKCS#12 default).
const WRITE_ITERATIONS: u32 = 2048;
/// Refuse absurd iteration counts from untrusted files.
const MAX_ITERATIONS: u32 = 10_000_000;

#[derive(Sequence)]
struct EncryptedPrivateKeyInfo {
    encryption_algorithm: AlgorithmIdentifierOwned,
    encrypted_data: OctetString,
}

#[derive(Sequence)]
struct Pbes2Params {
    key_derivation_func: AlgorithmIdentifierOwned,
    encryption_scheme: AlgorithmIdentifierOwned,
}

#[derive(Sequence)]
struct Pbkdf2Params {
    salt: OctetString,
    iteration_count: u32,
    #[asn1(optional = "true")]
    key_length: Option<u32>,
    #[asn1(optional = "true")]
    prf: Option<AlgorithmIdentifierOwned>,
}

#[derive(Sequence)]
struct Pkcs12PbeParams {
    salt: OctetString,
    iterations: u32,
}

fn params<T: for<'a> der::Decode<'a>>(alg: &AlgorithmIdentifierOwned, what: &str) -> Result<T> {
    let any = alg
        .parameters
        .as_ref()
        .ok_or_else(|| anyhow!("{what} parameters are missing"))?;
    let der_bytes = any
        .to_der()
        .map_err(|e| anyhow!("{what} parameters: {e}"))?;
    T::from_der(&der_bytes).map_err(|e| anyhow!("{what} parameters: {e}"))
}

fn to_any<T: der::Encode>(value: &T, what: &str) -> Result<Any> {
    let der_bytes = value.to_der().map_err(|e| anyhow!("encode {what}: {e}"))?;
    Any::from_der(&der_bytes).map_err(|e| anyhow!("{what} as ANY: {e}"))
}

fn check_iterations(iterations: u32) -> Result<()> {
    if iterations == 0 || iterations > MAX_ITERATIONS {
        bail!("unsupported PBE iteration count {iterations}");
    }
    Ok(())
}

fn cbc_decrypt<C>(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>>
where
    cbc::Decryptor<C>: aes::cipher::KeyIvInit,
    C: aes::cipher::BlockDecryptMut + aes::cipher::BlockCipher,
{
    let decryptor = cbc::Decryptor::<C>::new_from_slices(key, iv)
        .map_err(|_| anyhow!("invalid cipher key or IV length"))?;
    let mut buf = Zeroizing::new(data.to_vec());
    let len = decryptor
        .decrypt_padded_mut::<aes::cipher::block_padding::Pkcs7>(&mut buf)
        .map_err(|_| anyhow!("decrypt private key: wrong password or corrupt data"))?
        .len();
    buf.truncate(len);
    Ok(buf)
}

/// Decrypt DER `EncryptedPrivateKeyInfo` with `password`, returning the DER `PrivateKeyInfo`.
pub(crate) fn decrypt_encrypted_private_key_info(
    der_bytes: &[u8],
    password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let info = EncryptedPrivateKeyInfo::from_der(der_bytes)
        .map_err(|e| anyhow!("decode EncryptedPrivateKeyInfo: {e}"))?;
    let alg = &info.encryption_algorithm;
    let data = info.encrypted_data.as_bytes();
    if alg.oid == OID_PKCS12_PBE_SHA1_3DES || alg.oid == OID_PKCS12_PBE_SHA1_2DES {
        let is_two_key = alg.oid == OID_PKCS12_PBE_SHA1_2DES;
        let p: Pkcs12PbeParams = params(
            alg,
            if is_two_key {
                "pbeWithSHAAnd2-KeyTripleDES-CBC"
            } else {
                "pbeWithSHAAnd3-KeyTripleDES-CBC"
            },
        )?;
        check_iterations(p.iterations)?;
        let decrypt_with_pw = |pw_bytes: &[u8]| -> Result<Zeroizing<Vec<u8>>> {
            let key_len = if is_two_key { 16 } else { 24 };
            let raw_key = pkcs12_kdf_sha1(pw_bytes, p.salt.as_bytes(), 1, p.iterations, key_len);
            let iv = pkcs12_kdf_sha1(pw_bytes, p.salt.as_bytes(), 2, p.iterations, 8);
            if is_two_key {
                let mut key24 = Zeroizing::new([0u8; 24]);
                key24[..16].copy_from_slice(&raw_key);
                key24[16..24].copy_from_slice(&raw_key[..8]);
                cbc_decrypt::<des::TdesEde3>(key24.as_ref(), &iv, data)
            } else {
                cbc_decrypt::<des::TdesEde3>(&raw_key, &iv, data)
            }
        };
        let bmp = bmp_password(password);
        return match decrypt_with_pw(&bmp) {
            Ok(plain) => Ok(plain),
            Err(_) if password.is_empty() => decrypt_with_pw(&[]),
            Err(err) => Err(err),
        };
    }
    if alg.oid != OID_PBES2 {
        bail!("unsupported private key encryption algorithm {}", alg.oid);
    }
    let pbes2: Pbes2Params = params(alg, "PBES2")?;
    if pbes2.key_derivation_func.oid != OID_PBKDF2 {
        bail!(
            "unsupported PBES2 key derivation function {}",
            pbes2.key_derivation_func.oid
        );
    }
    let kdf: Pbkdf2Params = params(&pbes2.key_derivation_func, "PBKDF2")?;
    check_iterations(kdf.iteration_count)?;
    let scheme = &pbes2.encryption_scheme;
    let iv: OctetString = params(scheme, "PBES2 encryption scheme")?;
    let key_len = match scheme.oid {
        oid if oid == OID_AES128_CBC => 16,
        oid if oid == OID_AES192_CBC => 24,
        oid if oid == OID_AES256_CBC => 32,
        oid if oid == OID_DES_EDE3_CBC => 24,
        oid => bail!("unsupported PBES2 encryption scheme {oid}"),
    };
    if let Some(len) = kdf.key_length
        && usize::try_from(len).ok() != Some(key_len)
    {
        bail!("PBKDF2 keyLength {len} does not match the encryption scheme");
    }
    let prf = match &kdf.prf {
        Some(alg) => {
            if let Some(params) = &alg.parameters
                && *params != Any::null()
            {
                bail!("PBKDF2 PRF {} parameters must be NULL or absent", alg.oid);
            }
            alg.oid
        }
        None => OID_HMAC_SHA1,
    };
    let mut key = Zeroizing::new(vec![0u8; key_len]);
    let salt = kdf.salt.as_bytes();
    let pw = password.as_bytes();
    match prf {
        oid if oid == OID_HMAC_SHA1 => {
            pbkdf2::pbkdf2_hmac::<sha1::Sha1>(pw, salt, kdf.iteration_count, &mut key)
        }
        oid if oid == OID_HMAC_SHA256 => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw, salt, kdf.iteration_count, &mut key)
        }
        oid if oid == OID_HMAC_SHA384 => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha384>(pw, salt, kdf.iteration_count, &mut key)
        }
        oid if oid == OID_HMAC_SHA512 => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pw, salt, kdf.iteration_count, &mut key)
        }
        oid => bail!("unsupported PBKDF2 PRF {oid}"),
    }
    let iv = iv.as_bytes();
    match scheme.oid {
        oid if oid == OID_AES128_CBC => cbc_decrypt::<aes::Aes128>(&key, iv, data),
        oid if oid == OID_AES192_CBC => cbc_decrypt::<aes::Aes192>(&key, iv, data),
        oid if oid == OID_AES256_CBC => cbc_decrypt::<aes::Aes256>(&key, iv, data),
        _ => cbc_decrypt::<des::TdesEde3>(&key, iv, data),
    }
}

/// Encrypt DER `PrivateKeyInfo` as `EncryptedPrivateKeyInfo` with PBES2 (PBKDF2-HMAC-SHA256,
/// AES-256-CBC) — the scheme psign's test PKI uses for every PFX key bag.
pub(crate) fn encrypt_private_key_info_pbes2_aes256(
    private_key_info_der: &[u8],
    password: &str,
) -> Result<Vec<u8>> {
    use rand::RngCore as _;
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, WRITE_ITERATIONS, key.as_mut());
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(key.as_ref(), &iv)
        .map_err(|_| anyhow!("AES-256-CBC key/IV"))?
        .encrypt_padded_vec_mut::<aes::cipher::block_padding::Pkcs7>(private_key_info_der);

    let kdf = Pbkdf2Params {
        salt: OctetString::new(salt.to_vec()).map_err(|e| anyhow!("PBKDF2 salt: {e}"))?,
        iteration_count: WRITE_ITERATIONS,
        key_length: None,
        prf: Some(AlgorithmIdentifierOwned {
            oid: OID_HMAC_SHA256,
            parameters: Some(Any::null()),
        }),
    };
    let pbes2 = Pbes2Params {
        key_derivation_func: AlgorithmIdentifierOwned {
            oid: OID_PBKDF2,
            parameters: Some(to_any(&kdf, "PBKDF2 parameters")?),
        },
        encryption_scheme: AlgorithmIdentifierOwned {
            oid: OID_AES256_CBC,
            parameters: Some(to_any(
                &OctetString::new(iv.to_vec()).map_err(|e| anyhow!("AES IV: {e}"))?,
                "AES-256-CBC IV",
            )?),
        },
    };
    EncryptedPrivateKeyInfo {
        encryption_algorithm: AlgorithmIdentifierOwned {
            oid: OID_PBES2,
            parameters: Some(to_any(&pbes2, "PBES2 parameters")?),
        },
        encrypted_data: OctetString::new(ciphertext)
            .map_err(|e| anyhow!("encryptedData OCTET STRING: {e}"))?,
    }
    .to_der()
    .map_err(|e| anyhow!("encode EncryptedPrivateKeyInfo: {e}"))
}

/// PKCS#12 password: big-endian BMPString with a two-byte NUL terminator (RFC 7292 Appendix B.1).
fn bmp_password(password: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(password.len() * 2 + 2));
    for unit in password.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// RFC 7292 Appendix B.2 key derivation with SHA-1 (u = 20, v = 64).
fn pkcs12_kdf_sha1(
    password: &[u8],
    salt: &[u8],
    id: u8,
    iterations: u32,
    out_len: usize,
) -> Zeroizing<Vec<u8>> {
    use zeroize::Zeroize as _;
    const U: usize = 20;
    const V: usize = 64;
    let fill = |src: &[u8]| -> Zeroizing<Vec<u8>> {
        if src.is_empty() {
            return Zeroizing::new(Vec::new());
        }
        let len = V * src.len().div_ceil(V);
        Zeroizing::new((0..len).map(|i| src[i % src.len()]).collect())
    };
    let d = [id; V];
    let mut i_block = fill(salt);
    let pw_block = fill(password);
    i_block.extend_from_slice(&pw_block);
    drop(pw_block);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let mut b = Zeroizing::new([0u8; V]);
    while out.len() < out_len {
        let mut hasher = sha1::Sha1::new();
        hasher.update(d);
        hasher.update(i_block.as_slice());
        let mut a = hasher.finalize();
        for _ in 1..iterations {
            a = sha1::Sha1::digest(a);
        }
        let take = (out_len - out.len()).min(U);
        out.extend_from_slice(&a[..take]);
        if out.len() >= out_len {
            a.as_mut_slice().zeroize();
            break;
        }
        // I_j = (I_j + B + 1) mod 2^(8v) for each v-byte block of I.
        for k in 0..V {
            b[k] = a[k % U];
        }
        a.as_mut_slice().zeroize();
        for chunk in i_block.chunks_mut(V) {
            let mut carry = 1u16;
            for k in (0..V).rev() {
                let sum = u16::from(chunk[k]) + u16::from(b[k]) + carry;
                chunk[k] = (sum & 0xff) as u8;
                carry = sum >> 8;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbes2_round_trip() {
        let plain = b"0123456789abcdef private key info bytes".to_vec();
        let enc = encrypt_private_key_info_pbes2_aes256(&plain, "pässwörd").unwrap();
        let dec = decrypt_encrypted_private_key_info(&enc, "pässwörd").unwrap();
        assert_eq!(dec.as_slice(), plain.as_slice());
        // The salt and IV are random, so a wrong password yields valid-looking PKCS#7 padding
        // about once in 256 runs; CBC decryption alone cannot always reject it. What is
        // guaranteed is that the wrong password never recovers the plaintext.
        let wrong = decrypt_encrypted_private_key_info(&enc, "wrong");
        assert!(wrong.is_err() || wrong.unwrap().as_slice() != plain.as_slice());
    }

    #[test]
    fn pkcs12_kdf_matches_reference_vector() {
        // OpenSSL / BouncyCastle PKCS#12 KDF vector: password "smeg", salt 0A58CF64530D823F,
        // id 1, 1 iteration, 24 bytes.
        let pw = bmp_password("smeg");
        let salt = [0x0a, 0x58, 0xcf, 0x64, 0x53, 0x0d, 0x82, 0x3f];
        let key = pkcs12_kdf_sha1(&pw, &salt, 1, 1, 24);
        assert_eq!(
            key.as_slice(),
            &[
                0x8a, 0xaa, 0xe6, 0x29, 0x7b, 0x6c, 0xb0, 0x46, 0x42, 0xab, 0x5b, 0x07, 0x78, 0x51,
                0x28, 0x4e, 0xb7, 0x12, 0x8f, 0x1a, 0x2a, 0x7f, 0xbc, 0xa3
            ]
        );
        let iv = pkcs12_kdf_sha1(&pw, &salt, 2, 1, 8);
        assert_eq!(
            iv.as_slice(),
            &[0x79, 0x99, 0x3d, 0xfe, 0x04, 0x8d, 0x3b, 0x76]
        );
    }
}
