# Composite ML-DSA Authenticode

psign signs and verifies Authenticode and CMS signatures with **composite ML-DSA** keys
([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), formerly `draft-ietf-lamps-pq-composite-sigs`). A composite key
pairs a pure ML-DSA key ([`ml-dsa-authenticode.md`](ml-dsa-authenticode.md)) with an RSA or ECDSA key. A signature is
valid only when both components verify, so it stays secure as long as either algorithm holds.

Microsoft lists composite ML-DSA as planned for a later phase of AD CS
([post-quantum cryptography in AD CS](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/post-quantum-cryptography-overview)).
Windows 11 build 26200 already implements the four ML-DSA + NIST P-256/P-384 composites in CNG (see
[Interoperability](#interoperability)).

## Algorithms

psign implements the composites whose traditional component is RSA or ECDSA over a NIST curve. The CLI name is the
`--key-algorithm` value of the test PKI commands. The CMS digest is the `--digest` (`signtool /fd`) the key requires.

| CLI name | OID | Traditional component | CMS digest | Windows 26200 |
|----------|-----|-----------------------|------------|:-------------:|
| `mldsa44-rsa2048-pss-sha256` | `1.3.6.1.5.5.7.6.37` | RSASSA-PSS 2048, SHA-256 | SHA-256 | |
| `mldsa44-rsa2048-pkcs15-sha256` | `1.3.6.1.5.5.7.6.38` | RSASSA-PKCS1-v1_5 2048, SHA-256 | SHA-256 | |
| `mldsa44-ecdsa-p256-sha256` | `1.3.6.1.5.5.7.6.40` | ECDSA P-256, SHA-256 | SHA-256 | yes |
| `mldsa65-rsa3072-pss-sha512` | `1.3.6.1.5.5.7.6.41` | RSASSA-PSS 3072, SHA-256 | SHA-512 | |
| `mldsa65-rsa3072-pkcs15-sha512` | `1.3.6.1.5.5.7.6.42` | RSASSA-PKCS1-v1_5 3072, SHA-256 | SHA-512 | |
| `mldsa65-rsa4096-pss-sha512` | `1.3.6.1.5.5.7.6.43` | RSASSA-PSS 4096, SHA-384 | SHA-512 | |
| `mldsa65-rsa4096-pkcs15-sha512` | `1.3.6.1.5.5.7.6.44` | RSASSA-PKCS1-v1_5 4096, SHA-384 | SHA-512 | |
| `mldsa65-ecdsa-p256-sha512` | `1.3.6.1.5.5.7.6.45` | ECDSA P-256, SHA-256 | SHA-512 | yes |
| `mldsa65-ecdsa-p384-sha512` | `1.3.6.1.5.5.7.6.46` | ECDSA P-384, SHA-384 | SHA-512 | yes |
| `mldsa87-ecdsa-p384-sha512` | `1.3.6.1.5.5.7.6.49` | ECDSA P-384, SHA-384 | SHA-512 | yes |
| `mldsa87-rsa3072-pss-sha512` | `1.3.6.1.5.5.7.6.52` | RSASSA-PSS 3072, SHA-256 | SHA-512 | |
| `mldsa87-rsa4096-pss-sha512` | `1.3.6.1.5.5.7.6.53` | RSASSA-PSS 4096, SHA-384 | SHA-512 | |
| `mldsa87-ecdsa-p521-sha512` | `1.3.6.1.5.5.7.6.54` | ECDSA P-521, SHA-512 | SHA-512 | |

The ML-DSA parameter set is the number after `mldsa`. RFC 10073 recommends `mldsa44-ecdsa-p256-sha256`,
`mldsa65-ecdsa-p256-sha512`, `mldsa65-rsa3072-pss-sha512` and `mldsa87-ecdsa-p384-sha512`.

psign recognizes the other five RFC 10073 OIDs but rejects them as unsupported:

- the Ed25519 composites (`.39`, `.48`);
- the Ed448 composite (`.51`), whose SHAKE256 pre-hash has no Authenticode digest;
- the Brainpool composites (`.47`, `.50`).

## Encoding

- **Signature** (RFC 10073 §3):
  - Both components sign the message representative `M' = Prefix || Label || len(ctx) || ctx || PH(M)`.
  - `Prefix` is ASCII `CompositeAlgorithmSignatures2025`. `Label` is the algorithm's `COMPSIG-…` domain separator. `PH` is the algorithm's pre-hash (SHA-256 or SHA-512).
  - The ML-DSA component signs `M'` with `Label` as its FIPS 204 context. The traditional component signs `M'` with its own hash. RSASSA-PSS uses MGF1 with the same hash and a salt as long as the hash output.
  - The signature value is `mldsaSig || tradSig`. ECDSA signatures are DER `Ecdsa-Sig-Value`.
  - X.509 and CMS use an empty application context (`ctx`).
- **Certificates and CRL/OCSP**:
  - `SubjectPublicKeyInfo.algorithm` and `signatureAlgorithm` are the composite OID with **absent** parameters. Present parameters are rejected.
  - The public key is `mldsaPK || tradPK`: a DER `RSAPublicKey` for RSA, or an uncompressed point (`04 || X || Y`) for ECDSA.
  - psign checks the key layout: the exact RSA modulus size, canonical DER, and that the point is on the curve.
  - Chains may mix RSA, pure ML-DSA and composite certificates.
- **CMS `SignerInfo`** ([RFC 10082](https://www.rfc-editor.org/rfc/rfc10082)):
  - `signatureAlgorithm` is the composite OID with absent parameters.
  - The signature covers the DER `SignedAttributes` directly, like pure ML-DSA.
  - `digestAlgorithm` **must** equal the composite pre-hash: SHA-256 for `.37`, `.38` and `.40`, SHA-512 for the others. psign refuses to sign with another `--digest`, and the verifier rejects a mismatch. Native `signtool` enforces the same rule (`/fd sha384` with a SHA-512 composite fails with `0x8007000D`).
- **Private keys** (RFC 10073 §4.2):
  - The raw key is `mldsaSeed || tradSK`: the 32-byte ML-DSA seed, then a two-prime DER `RSAPrivateKey`, or a DER `ECPrivateKey` (version 1, named-curve `parameters`, no `publicKey`).
  - PKCS#8 carries the composite OID with absent parameters and those bytes as `privateKey`. An optional PKCS#8 `publicKey` must match the key.
  - psign requires strict DER and rejects RSA keys whose CRT values (`exponent1`, `exponent2`, `coefficient`) do not match the key. An `ECPrivateKey` without the optional curve `parameters` is accepted and re-encoded with them, in both Rust and C#.
  - PKCS#12 key bags use the same PBES2 scheme as pure ML-DSA keys.
- **Determinism**:
  - The ML-DSA component and RSASSA-PKCS1-v1_5 are deterministic in both stacks. Rust and C# therefore produce byte-identical signatures for the PKCS#1 v1.5 composites.
  - ECDSA is deterministic (RFC 6979) in Rust and randomized in C#, which uses the platform's ECDSA. RSASSA-PSS uses a random salt in both. The differential tests cross-verify those outputs instead of comparing bytes.

## Usage

```powershell
psign-tool portable generate-root-ca --key-algorithm mldsa87-ecdsa-p384-sha512 --subject "CN=Composite Root" --cert-out root.cer --pfx-out root.pfx --password Pass123!
psign-tool portable issue-code-signing-cert --ca-pfx root.pfx --ca-password Pass123! --key-algorithm mldsa65-ecdsa-p256-sha512 --subject "CN=Composite Leaf" --pfx-out leaf.pfx --password Pass123!
psign-tool --mode portable sign --pfx leaf.pfx --password Pass123! --digest sha512 app.exe
psign-tool --mode portable verify --trusted-ca root.cer app.exe
```

Signing with the wrong digest fails with an error that names the required `--digest`.

## Interoperability

These results were checked on Windows 11 build 26200 with the Windows SDK 10.0.26100 `signtool.exe`:

- **Which composites Windows supports**: CNG implements `id-MLDSA44-ECDSA-P256-SHA256`, `id-MLDSA65-ECDSA-P256-SHA512`, `id-MLDSA65-ECDSA-P384-SHA512` and `id-MLDSA87-ECDSA-P384-SHA512`.
  - `certutil -dump` verifies the self-signed RFC 10073 test certificates for those four.
  - It rejects every other composite with `NTE_BAD_ALGID`.
- **Signing with native `signtool`**:
  - `signtool sign /f leaf.pfx /fd <pre-hash>` signs with psign-generated PFX files for those four algorithms. psign's portable verifier accepts the result.
  - PFX files with RSA or P-521 composite keys do not import (`NTE_BAD_DATA`).
- **`WinVerifyTrust`** (`Get-AuthenticodeSignature`):
  - It accepts psign signatures for those four algorithms and reports only the untrusted test root (`CERT_E_UNTRUSTEDROOT`).
  - It reports psign RSA and P-521 composite signatures as not signed (`TRUST_E_NOSIGNATURE`), because CNG lacks those algorithms. psign's portable verifier accepts them.
  - It reports a hash mismatch (`TRUST_E_BAD_DIGEST`) for tampered files.

## Tests

- [`tests/composite_ml_dsa_vectors.rs`](../tests/composite_ml_dsa_vectors.rs) runs the official RFC 10073 Appendix E vectors ([`tests/fixtures/composite-ml-dsa`](../tests/fixtures/composite-ml-dsa/README.md)). It checks:
  - signature verification, with and without context;
  - byte-exact private key and PKCS#8 re-encoding;
  - self-signed certificate verification.
- [`tests/composite_ml_dsa_authenticode.rs`](../tests/composite_ml_dsa_authenticode.rs) covers end-to-end flows:
  - every Authenticode format, and every supported leaf algorithm under a composite root;
  - the digest rule, tamper and wrong-root detection, and mixed chains;
  - cert-store signing, XMLDSig rejection, and native `signtool` interop on Windows.
- Composite-signed CRLs and OCSP responses, the RFC 10082 `digestAlgorithm` check on the verifier side, and the RSASSA-PSS salt length (exactly the hash length) have negative tests in both Rust and C#.
- `dotnet/src/Devolutions.Psign.Tests/Core/CompositeMlDsaTests.cs` runs the same vectors against the C# port.
- `Cli/CompositeMlDsaRustDifferentialTests.cs` checks that test PKI, PFX files and signatures interoperate in both directions with the Rust tool. It also checks byte-identical PKCS#1 v1.5 composite outputs and matching error text.

## Implementation notes

- Rust: `psign_core::composite_ml_dsa` (verification) and `psign_signing::composite_ml_dsa_key` (keys and signing).
- C#: `Devolutions.Psign.Core.Crypto.CompositeMlDsa` and `Devolutions.Psign.Signing.Keys.CompositeMlDsaPrivateKey`.
- picky-asn1-x509 0.15.4 and earlier releases reject unknown algorithm OIDs. Composite OID parsing landed on picky-rs master ([Devolutions/picky-rs#619](https://github.com/Devolutions/picky-rs/pull/619)) but is not released yet.
  - Until it is, the workspace's `[patch.crates-io]` takes `picky-asn1`, `picky-asn1-der` and `picky-asn1-x509` from picky-rs master. `Cargo.lock` pins the commit.
  - The patch does not apply to a `psign-core` built from crates.io: there, the picky-based chain code cannot parse certificates with composite keys or signatures. Replace the patch with a version bump once picky releases the change.

## Not supported

- **Ed25519, Ed448 and Brainpool composites**: recognized by OID and rejected.
- **XML digital signatures**: VSIX, ClickOnce and App Installer have no composite `SignatureMethod`, so psign rejects composite keys for them. RDP file signing is also RSA-only.
- **Remote signers and prehash flows**: Azure Key Vault, Artifact Signing and `nupkg-signature-pkcs7-prehash` sign a precomputed digest. Composite signatures cover the whole `SignedAttributes`, so these paths reject composite certificates.
- **TLS test certificates**: `issue-tls-server-cert` requires an RSA issuing CA.
