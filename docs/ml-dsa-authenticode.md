# ML-DSA (FIPS 204) Authenticode

psign signs and verifies Authenticode and CMS signatures with **pure ML-DSA** keys. It supports the three parameter
sets that Active Directory Certificate Services offers for code signing
([AD CS ML-DSA overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview)):

| Parameter set | OID | NIST category | Public key | Signature |
|---------------|-----|---------------|-----------:|----------:|
| ML-DSA-44 | `2.16.840.1.101.3.4.3.17` | 2 | 1312 B | 2420 B |
| ML-DSA-65 | `2.16.840.1.101.3.4.3.18` | 3 | 1952 B | 3309 B |
| ML-DSA-87 | `2.16.840.1.101.3.4.3.19` | 5 | 2592 B | 4627 B |

This document covers pure ML-DSA, as in AD CS. Composite ML-DSA (ML-DSA paired with RSA or ECDSA) is described in
[`composite-ml-dsa-authenticode.md`](composite-ml-dsa-authenticode.md). HashML-DSA is not supported.

## Encoding

- **Certificates and CRL/OCSP** ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)):
  - `SubjectPublicKeyInfo.algorithm` and `signatureAlgorithm` are `id-ml-dsa-*` with **absent** parameters. Present parameters are rejected.
  - Mixed chains are allowed, for example an RSA root issuing an ML-DSA leaf.
- **CMS `SignerInfo`** ([RFC 9882](https://www.rfc-editor.org/rfc/rfc9882)):
  - `signatureAlgorithm` is `id-ml-dsa-*` with absent parameters.
  - The signature covers the DER `SignedAttributes` (`SET OF Attribute`) directly, in pure mode with an empty context.
  - `digestAlgorithm` is SHA-256, SHA-384 or SHA-512, keeping Authenticode's NULL parameters. It hashes the content for the PKCS#9 `messageDigest` and, for Authenticode, the `SpcIndirectDataContent` subject digest.
  - `SignedData` / `SignerInfo` stay version 1, like RSA Authenticode.
- **Deterministic signing**:
  - psign signs with the deterministic ML-DSA variant, so the Rust and C# stacks produce byte-identical signatures for the same input.
  - Verifiers accept both deterministic and hedged signatures.
- **Private keys** ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) `ML-DSA-PrivateKey`):
  - PKCS#8 accepts the `seed` form `[0] IMPLICIT OCTET STRING (32)`, the `expandedKey` form, and the `both` form. A `both` key must be consistent, and the optional PKCS#8 public key must match.
  - psign writes the seed form when the seed is known.
  - PKCS#12 key bags (`keyBag` or `pkcs8ShroudedKeyBag`) are read with PBES2 (PBKDF2 HMAC-SHA1/256/384/512, AES-CBC or 3DES) or PKCS#12 SHA1-3DES.
  - psign writes PKCS#12 key bags with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC).

## Interoperability

These results were checked on Windows 11 build 26200 with the Windows SDK 10.0.26100 `signtool.exe`:

- `signtool sign /f` accepts psign-generated ML-DSA PFX files. psign's portable verifier accepts the resulting ML-DSA Authenticode signatures.
- `WinVerifyTrust` / `Get-AuthenticodeSignature` accepts psign's ML-DSA PE, MSI and PowerShell signatures. These only report the untrusted test root.
- .NET 10 `X509CertificateLoader.LoadPkcs12FromFile` loads psign ML-DSA PFX files with their private key. `SignedCms.CheckSignature` verifies psign ML-DSA CMS.

## Test fixtures

[`tests/fixtures/ml-dsa-authenticode`](../tests/fixtures/ml-dsa-authenticode/README.md) commits these items:

- a test-only ML-DSA-44/65/87 code-signing PKI;
- psign-signed vectors for every CMS-based format, including VBScript, JScript, WSF, WIM, ESD and a re-signed catalog;
- native `signtool.exe` ML-DSA signatures over PE, CAB, MSI, VBScript, JScript, WSF, WIM and a catalog.

[`tests/ml_dsa_fixtures.rs`](../tests/ml_dsa_fixtures.rs) checks the fixtures:

- The PKI chains and the PFX and PKCS#8 keys match their certificates.
- Each vector verifies with its own root only.
- Deterministic re-signing reproduces every vector except NuGet byte for byte.
- On Windows builds with ML-DSA, `WinVerifyTrust` accepts the psign signatures for every Authenticode format.

[`tests/ml_dsa_authenticode.rs`](../tests/ml_dsa_authenticode.rs) covers end-to-end flows with freshly generated PKI. These include cert-store import, XMLDSig rejection, tamper detection, and signing every format twice (re-signing replaces the previous signature) with ML-DSA and RSA.

## What works

| Area | ML-DSA support |
|------|----------------|
| Portable trust verify (`--mode portable verify`, `portable trust-verify-*`) | PE/WinMD, CAB, MSI/MSP, PowerShell and WSH scripts, WIM/ESD, ZIP, catalogs, detached PKCS#7, MSIX/AppX and bundles, NuGet. Covers ML-DSA leaf/intermediate/root chains, RFC 3161 TSA tokens, and CRL/OCSP responses signed with ML-DSA. |
| Local signing (`--mode portable sign --pfx`, `--cert-sha1` portable cert store, `portable sign-pe` / `sign-cab` / `sign-msi` / `sign-catalog`, NuGet, App Installer companion CMS) | All three parameter sets with SHA-256/384/512, over PE/WinMD, CAB, MSI/MSP, PowerShell scripts, WSH scripts (`.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`), WIM/ESD, existing and generated catalogs, ZIP, NuGet and MSIX/AppX. |
| Windows mode (`sign`, `verify`) | Delegates to `SignerSignEx3` / `WinVerifyTrust`, so it works where the OS has ML-DSA in CNG (verified on Windows 11 build 26200). PFX import falls back to the CNG KSP. |
| Test PKI (`portable generate-root-ca`, `issue-code-signing-cert`) | `--key-algorithm rsa|ml-dsa-44|ml-dsa-65|ml-dsa-87`. ML-DSA CAs sign with `id-ml-dsa-*` and can be loaded from PFX or from a certificate plus PKCS#8 key. |
| Portable certificate store (`cert-store import`, `import-pfx`) | ML-DSA PKCS#8 keys and PFX files. |
| PowerShell module (`Set-PsignSignature`, `Protect-PsignModule`) | `-PfxPath`, `-CertificatePath`/`-PrivateKeyPath` and `-Thumbprint` on every platform. A `-Certificate` object works when the runtime can export its ML-DSA key as PKCS#12 (.NET 10, or Windows with ML-DSA in CNG) and the key is exportable. |

## Not supported

- **XML digital signatures**: VSIX, ClickOnce and App Installer XML signing have no ML-DSA `SignatureMethod` in XMLDSig, so psign rejects ML-DSA keys for them with an explicit error. RDP file signing is also RSA-only.
- **Remote signers**: Azure Key Vault and Artifact Signing paths sign a precomputed digest. Pure ML-DSA signs the whole message, so these paths stay RSA-only until the services expose ML-DSA message signing.
- **TLS test certificates**: `issue-tls-server-cert` requires an RSA issuing CA.
