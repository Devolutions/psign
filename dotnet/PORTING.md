# C# port conventions

The `dotnet/` tree is a pure C# port of the Rust portable psign stack (no P/Invoke, no native helpers). These rules keep
the port consistent across contributors.

## Projects

| Project | Contents | May reference |
|---------|----------|---------------|
| `Devolutions.Psign.Core` | Format parsing, SIP digest recomputation, signature *extraction*, portable trust (anchors, chain building, AuthRoot CTL / CAB cache, RFC 3161 validation, revocation / online fetch, Artifact Signing identity checks), and `trust-verify-*` verifiers for every format. **No** private keys or CMS production. | BCL |
| `Devolutions.Psign.Signing` | CMS / PKCS#7 producers (`Cms/Pkcs7Builder.cs`), format signers, timestamp clients, remote signers (Azure Key Vault, Azure Artifact Signing), key / PFX / cert-store loading, test PKI generation, signature removal, `code` orchestration. | Core |
| `Devolutions.Psign.WebSign` | WebSign (port of the Rust `psign-websign` crate): managed strict Ed25519, payload / carrier format, signing keys, PE signing and verification, key records and the HTTPS key-record fetch. Does not reference Signing. | Core |
| `Devolutions.Psign.Cli` | `psign-tool` (managed) — argv-compatible with the Rust `psign-tool` portable surface. | all |
| `Devolutions.Psign.Server` | `psign-server` (managed) — port of `src/bin/psign-server.rs`: raw `Socket` HTTP/1.1, clap-compatible CLI, x509-cert builder / serde_json / base64 emulation for byte-identical deterministic output. | Core |
| `Devolutions.Psign.DepGraph` | `psign-depgraph` (managed, not packed) — port of `src/bin/depgraph.rs`; PE imports via `Core/Pe/PeImports` (goblin semantics). | Core |
| `Devolutions.Psign.Tests` | xUnit tests; fixtures come from `../tests/fixtures`. | all |

Namespaces generally follow folders, with `Devolutions.Psign.Verification` retained for the validation API even though
those sources now ship in the Core assembly. Mirror the Rust module name in the file / class name so reviewers can map
files 1:1 (for example `msi_digest.rs` → `Core/Msi/MsiDigest.cs`).

## Foundation types (use these, do not duplicate)

- `Hex` (`Lower`, `Upper`, `Decode`), `PsignException` (Rust `anyhow`; keep the Rust error message text where practical so CLI output matches).
- `AuthenticodeHashKind` + extensions (`DigestLength`, `Oid`, `Hash`, `CreateHasher`, `Name`) and `AuthenticodeHashKinds` (`FromDigestLength`, `FromOid`, `Parse`).
- `Oids` — add constants here rather than scattering string literals.
- `Asn1/Der` — minimal TLV reader/writer (`First`, `TlvAt`, `Children`, `EncodeTlv`, `EncodeSequence`, `EncodeSetOf` (DER-sorted), `EncodeOid`, `DecodeOid`). `System.Formats.Asn1.AsnReader/AsnWriter` are fine for higher-level structures. `Asn1/Asn1Time`.
- `Cms/CmsSignedData`, `Cms/CmsSignerInfo`, `Cms/CmsAttribute`, `Cms/AlgorithmIdentifier`, `Cms/Pkcs7Wire` — raw-preserving CMS model. `Encode()` reproduces DER byte-for-byte for DER input and sorts SET OF like the Rust `der` crate (the `certificates` set uses `CmsSignedData.CompareCertificateChoices`, the Rust `cms` crate's quirky order, not plain byte order).
- `Authenticode/SpcIndirectDataContent` (`ForPe/ForCab/ForMsi/ForScript/ForMsix/ForWsh/ForWim`, `Parse`, `Encode`), `Authenticode/AuthenticodeSignature` (authenticode-crate validation rules).
  `ForCab(kind, digest, signatureOffset)` writes the CAB `SpcLink` as an `SpcSerializedObject` carrying the hash of the
  little-endian signature offset (`1.3.6.1.4.1.311.2.5.1`, `CabSpcLinkValueDer`); `CabSpcLinkSignatureOffsetDigest` reads
  it back. `SpcSigInfoValueDer(version, guid)` builds the `SpcSigInfo` of the WSH (version 1, per-language GUID) and WIM
  (version 0x10000, EsdSip GUID) payloads.
- Format signing primitives (one per Rust `*_digest.rs` / `*_script.rs`; signers and `PortableCore` call these, never
  re-implement layouts): `Cab/CabDigest` (`StripAuthenticodeSignature`, `AppendAuthenticodePkcs7Signature` strips then
  zero-pads the signature area to 8 bytes, `SignatureOffsetForSigning`, `AuthenticodeDigestForSigning`,
  `AuthenticodeSpcIndirectData`, `VerifySignatureOffsetDigest`, also enforced by `VerifyDigestConsistency` and
  `TrustVerifyCab`), `Scripts/WshScript` (`PrepareForSigning` keeps the UTF-8 / UTF-8 BOM / UTF-16 encoding and replaces
  an existing block, returning `PreparedWshScript` with `DigestPayload`, `SpcIndirectData`, `EmbedPkcs7`;
  `FormatSignatureBlock`, `SipGuid`), `Esd/EsdDigest` (`PrepareWimForSigning` stages the signature offset at 0xBC and
  returns `PreparedWimSignature` with `Digest`, `Signed` and `WriteSigned`), `Catalog/CatalogDigest` (`CtlEContentDer`
  for re-signing a catalog over its existing CTL; malformed `ContentInfo` headers report the Rust `der` crate error text),
  `Msi/MsiDigest` (`EmbedPkcs7Signature` re-orders the `\u0005DigitalSignature` sector chain ascending after the
  `cfb` write, like Rust `normalize_root_stream_sector_order`), and `Scripts/PsScript` (`StripPowerShellSignatureBlock`,
  used before every PowerShell re-sign).
- `X509/CertificateInfo` (raw issuer/subject/serial/SPKI/extensions; `SameIssuerAndSerial`, `IsIssuerOf`, `VerifySignatureBy`), `X509/SignatureVerifier`, `X509/X509CertificateLoaderCompat`.
- Pure ML-DSA (FIPS 204, Rust `psign_core::ml_dsa`): `Crypto/MlDsa` (the managed ML-DSA-44/65/87 primitive: seed keygen,
  deterministic / hedged sign, verify, `PublicKeyFromExpandedKey`; it lives in Core because verification needs it and
  keeps the Signing assembly free of a second implementation) and `Crypto/MlDsaX509` (RFC 9881 OIDs with absent
  parameters, `FromName`, SPKI encode / decode, `VerifyWithSpki`, `VerifySignedStructure` for ML-DSA-signed
  certificates). CMS verification goes through `Verification/CmsTrustHelpers` (`SignerKeyKind`,
  `VerifyAuthenticodeIndirectDigestAndSignature`, `VerifyPkcs9MessageDigestAndSignature`, `VerifyMlDsaSignature`: RSA or
  RFC 9882 ML-DSA over the DER `signedAttrs`; RSA SHA-256 signers keep the `...RsaSha256` rules and texts, RSA SHA-384/512
  signers take the ML-DSA route with an RSA PKCS#1 v1.5 SHA-384/512 check, like Rust `rsa_signer_uses_sha384_or_sha512`), and chain checks through `Verification/TrustChain`
  (`VerifyCertChainAt`, `VerifySelfIssuedAnchorAt`, `VerifyCertSignature`, `CertIsMlDsaSigned`). Do not add per-format RSA-only signature checks.
- Composite ML-DSA (RFC 10073 / RFC 10082, Rust `psign_core::composite_ml_dsa`):
  - `Crypto/CompositeMlDsa` holds the algorithm table, OIDs, labels, pre-hash, `MessageRepresentative` and
    `VerifyWithSpki`. `CompositePublicKey` parses keys strictly and verifies both the ML-DSA and the RSA/ECDSA component.
  - Signature dispatch goes through `CompositeMlDsa.IsPqSignatureOid`, `IsPqSpki` and `VerifyPqWithSpki`, which cover
    pure and composite ML-DSA.
  - `CmsSignerKeyKind.CompositeMlDsa` counts as ML-DSA (`IsMlDsa()`). `VerifyMlDsaSignature` requires the composite
    pre-hash as the CMS `digestAlgorithm`.
- WebSign (`Devolutions.Psign.WebSign`, Rust `psign-websign`, see `docs/websign.md`):
  - `Ed25519` is the managed RFC 8032 primitive (the BCL has none): seed keygen, deterministic `Sign`, and a `Verify`
    that applies the `ed25519-dalek` `verify_strict` rules (canonical S, no small-order A or R, exact R match).
  - `WebSignFormat` mirrors the Rust `format` module (payload, key-domain field, linear PE digest, both carriers,
    `Embed` / `Remove`, JWK and key-record validation, `InterpretWebKeyResponse`) with the same error texts.
  - `WebSignSigner` mirrors the Rust `signing` module: `WebSignSigningKey` (private JWK in the reference member order)
    and the HTTPS key-record fetch (no redirects, 64 KiB cap, optional injected `HttpMessageHandler`; the CLI passes
    `SigningCommands.HttpHandlerFactory`).
  - Signatures are deterministic, so `Tests/Cli/WebSignRustDifferentialTests.cs` requires byte-identical signed images
    from both CLIs. Unit tests live in `Tests/WebSign`.
- `Pe/PeFile` (offsets, sections, cert table, Authenticode digest ranges), `Pe/PeAuthenticode` (digest, consistency, nth PKCS#7), `Pe/PeEmbed` (checksum, `WIN_CERTIFICATE`, prepare/append/replace/remove).
- ZIP (Rust `zip` 0.6.6 + `miniz_oxide` 0.8.9 emulation, all under `Core/Zip`): `ZipCrateArchive` / `ZipCrateEntry` /
  `ZipFormatException` (reader: `ByName` / `RequireByName` for metadata, `ByIndex` / `OpenByName` / `TryOpenByName` for
  Rust `by_index` / `by_name` validation, `Read`, `ReadRaw`, `DataStart`), `ZipCrateWriter` (`StartFile`, `AddDirectory`,
  `Finish`, `WriteStored`), `MinizDeflater` (one-shot `Compress` or streaming with `DeflateFlush`), `ZipCrc32`,
  `ZipDateTime`. `Core/Msix/QuickXml` is the quick-xml event reader/writer used by MSIX manifest rewriting (not a DOM;
  `Core/Xml/XmlC14n` / `XmlTextScan` serve XMLDSig and text scanning).
- OLE compound files (Rust `cfb` 0.14.0 emulation): `Core/Msi/CfbFile` (`Open` permissive like `CompoundFile::open`,
  `Create`, `CreateStorage`, `CreateStream` create-or-overwrite + write, `ReadStream`, `Children`, `FindChild`,
  `CompareNames`). It edits the image in place exactly like the crate (free-sector reuse order, appended sectors, FAT /
  DIFAT / MiniFAT growth, unbalanced directory inserts, individual header field writes), so MSI / MSP / MST outputs are
  byte-identical to Rust. Do not reintroduce a third-party CFB library in `src/`; tests use OpenMcdf only as an
  independent reader.
- Text / encoding: `Text/RustText` (strict UTF-8, Rust string helpers), `Text/Base64Standard` (Rust `base64` `STANDARD`
  decode with its error texts, plus the lenient ClickOnce `DecodeXmlDsig`), `Json/RustJson` (the only serde_json-compatible
  writer: `Pretty` / `Compact` with optional `sortKeys`, `ToStringPretty<T>` for System.Text.Json models, `String`,
  `StringArray`, `SortedObject`, `CompareUtf8` / `Utf8Comparer`), `IoErrorText` (Rust `std::io::Error` display text;
  `Message`, `Inner`).
- Certificates and keys: `X509/CertificateLoader` (Rust `rdp::parse_certificate`: `ParseCertificate`, `ParseCertificates`,
  `ParsePemBundle`, `PemText`, `DecodeSinglePem`, `PemOrDerToDer`), `Signing/Keys/PrivateKeyLoader` (Rust
  `rdp::parse_rsa_private_key`: `ParseRsaPrivateKey`, `ParseRsaPrivateKeyMaterial`, `LoadPkcs8KeyPemFile`),
  `Signing/ArtifactSigning/ArtifactSigningCertificates` (Rust `parse_artifact_signing_certificates`).
- Local signing keys: `Signing/Keys/LocalSigningKey` (Rust `LocalSigningKey`: `FromPemOrDer(keyBytes, signerCert)` parses
  RSA or ML-DSA and checks the key against the certificate with the Rust error chain, `CreateSigner`, `RequireRsa(format)`
  for RSA-only formats, `XmlSignatureUnsupported`), `Signing/Keys/MlDsaPrivateKey` (Rust `MlDsaPrivateKey`: RFC 9881
  PKCS#8 `seed` / `expandedKey` / `both` forms, canonical `ToPkcs8Der`, deterministic `Sign`), and
  `Signing/Keys/PrivateKeyMaterial` (`PrivateKeyAlgorithm.MlDsa`, `MlDsaKey`, `FromMlDsa`). Every format signer that
  takes a local key goes through `LocalSigningKey`; XMLDSig (VSIX, ClickOnce, App Installer) and RDP call `RequireRsa`.
  `Signing/CertStore/PortableCertStore.CanonicalPkcs8KeyForCertificate` canonicalizes a stored key (RSA or ML-DSA).
- Signing: `Signing/Cms/Pkcs7Builder` (Authenticode + generic CMS producers, signed attribute profiles, timestamp-token attachment), `IDigestSigner`, `RsaDigestSigner`, `PrecomputedDigestSigner`, `Signing/Cms/Rfc3161TimestampAttribute` (which unsigned attribute carries an RFC 3161 token).
  Signers that sign the DER signed attributes themselves implement `IMessageSigner` (`MlDsaMessageSigner`,
  `CompositeMlDsaMessageSigner`, `PrecomputedMessageSigner`); `Pkcs7Builder` then writes their `SignatureAlgorithm`
  (`id-ml-dsa-*` or the composite OID, absent parameters)
  and keeps the SHA-2 `digestAlgorithm` (`AuthenticodeSignedAttributesDer` + `CreateAuthenticodeWithSignature` for split
  flows). Composite signers also check that the file digest equals the composite pre-hash (`EnsureDigest`). Composite keys
  are `Signing/Keys/CompositeMlDsaPrivateKey`: the ML-DSA seed plus the RSA or EC key, in the RFC 10073 raw and PKCS#8
  forms. Test PKI key choice is
  `Signing/Pki/TestPkiKeyAlgorithm` (`Rsa`, `FromMlDsa`, `FromComposite`, `Parse`); ML-DSA and composite CAs load through
  `TestPki.LoadTestCaIssuerFromPfx` / `LoadTestCaIssuerFromCertAndKey`, and ML-DSA and composite PKCS#12 key bags use a 16-byte PBES2
  salt like Rust.
- Tests: `RustTool` (`Run` / `RunOk` / `RunBytes`, UTF-8 decoding, optional env overrides such as `RustTool.NoAutoTrust`),
  `Cli/CliHarness` (in-process managed CLI vs Rust CLI), `LocalHttpServer` (loopback mock for TSA / Key Vault / Artifact
  Signing), `Signing/PfxIdentity` (vendored test PFX), `Cli/GeneratedTestPki` (BCL-generated root + leaf on disk; the
  library generator is `Signing.Pki.TestPki`), `TempDir`, `Fixtures`.

## Behavioral parity

- Output must be byte-identical to Rust where Rust is deterministic (RSA PKCS#1 v1.5 and deterministic ML-DSA signatures,
  DER, embedded layouts, JSON/text CLI output). The committed ML-DSA fixtures (`tests/fixtures/ml-dsa-authenticode`) are
  re-signed byte for byte by `Tests/Signing/MlDsaFixtureTests.cs` without the Rust tool. Differential tests use the Rust tool through `Tests/RustTool.cs` (`[SkippableFact]` +
  `RustTool.Require()`); see `Tests/Signing/Pkcs7BuilderParityTests.cs` for the pattern. Build the Rust tool with
  `cargo build -p psign --bin psign-tool` at the repo root.
  `Tests/Cli/FormatSigningRustDifferentialTests.cs` signs and re-signs every portable format with RSA and ML-DSA PFX files
  through both CLIs and compares the bytes.
  Composite ML-DSA + RSASSA-PKCS1-v1_5 signatures are byte-identical too. Composite ECDSA (randomized in .NET,
  RFC 6979 in Rust) and RSASSA-PSS (random salt) signatures are not, so
  `Tests/Cli/CompositeMlDsaRustDifferentialTests.cs` cross-verifies them in both directions instead.
- Port the Rust unit tests that exercise fixtures under `tests/fixtures`. Use `Fixtures.Bytes("relative/path")`.
- Prefer BCL crypto (`RSA`, `ECDsa`, `IncrementalHash`, `X509Certificate2`, `CertificateRequest`). Never rely on the OS
  certificate store or `X509Chain` with the system trust: portable trust uses explicit anchors only.
- Targets: libraries `net8.0;net10.0`, CLI/tests `net10.0`. Guard newer APIs with `#if NET9_0_OR_GREATER`.
- Nullable enabled, file-scoped namespaces, 4-space indent, braces on new lines.
- NativeAOT / trimming: every project under `src/` except the tests sets `IsAotCompatible`, and the build must stay free
  of `IL2xxx` / `IL3xxx` warnings (CI publishes the three tools with `PublishAot=true -p:TreatWarningsAsErrors=true`).
  No reflection-based System.Text.Json: build output with `JsonNode` + `RustJson`, or add the model type to a
  source-generated context (`Verification/VerificationJsonContext`) and pass its `JsonTypeInfo<T>`. When adding a
  `JsonObject` to a `JsonArray`, cast to `JsonNode` so the non-generic `Add` is used. No `Type.GetType`, `Activator`,
  `dynamic`, `Reflection.Emit` or `MakeGenericType`. (The PowerShell module is exempt: it is loaded by PowerShell.)

## Build / test

```powershell
dotnet build dotnet/Devolutions.Psign.slnx
dotnet test dotnet/src/Devolutions.Psign.Tests
```
