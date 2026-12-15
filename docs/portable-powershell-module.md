# Portable PowerShell module

`Devolutions.Psign` is a PowerShell 7.4 / .NET 8 binary module that exposes portable Authenticode cmdlets over the pure C# psign stack (`Devolutions.Psign.Core`, `Devolutions.Psign.Verification`, `Devolutions.Psign.Signing` under `dotnet/`). It loads no native library, so the same module payload runs on Windows, Linux, and macOS on any architecture .NET 8 supports. The module does not call `WinVerifyTrust`, `CryptUIWizDigitalSign`, `SignerSignEx`, or registered Windows SIP DLLs.

## Cmdlets

- `Set-PsignSignature`
- `Get-PsignSignature`
- `Get-PsignArtifactSigningPublisherId`
- `Test-PsignArtifactSigning`

Both cmdlets accept `-FilePath` and `-LiteralPath`. `-LiteralPath` accepts the same `PSPath` and `LP` aliases as the built-in Authenticode cmdlets. When the input is a directory, the module treats it as a PowerShell module tree and recursively processes PowerShell files plus portable signing neighbors such as `.dll`, `.exe`, PE-format `.com`, `.nupkg`, `.snupkg`, `.vsix`, `.manifest`, `.application`, `.vsto`, and `.appinstaller`.

Both cmdlets also support the built-in Authenticode content parameter shape:

```powershell
$signed = Set-PsignSignature -SourcePathOrExtension '.ps1' -Content $bytes -Certificate $exportableCertificate
Get-PsignSignature -SourcePathOrExtension '.ps1' -Content $signed.Content
```

## Signing inputs

`Set-PsignSignature` supports local exportable RSA key material:

```powershell
Set-PsignSignature -LiteralPath .\tool.exe -CertificatePath .\signer.cer -PrivateKeyPath .\signer.key
Set-PsignSignature -LiteralPath .\script.ps1 -Certificate $exportableCertificate
Set-PsignSignature -LiteralPath .\package.msix -PfxPath .\signer.pfx -Password $password
Set-PsignSignature -LiteralPath .\tool.exe -Thumbprint $sha1 -CertStoreDirectory .\cert-store
```

The P/Invoke ABI also accepts in-memory DER certificate and PKCS#8 private-key material. Non-exportable local keys fail explicitly; use file-backed key material, PFX files with exportable keys, or the portable file-backed cert store.

The portable cert store follows the same layout as `psign-tool cert-store`: `<base>\<scope>\<store>\<SHA1>.der` plus `<SHA1>.key`, where scope is `CurrentUser` or `LocalMachine` and the private key is unencrypted PKCS#8 PEM. `-Thumbprint` has `-Sha1` and `-PortableStoreThumbprint` aliases. If `-CertStoreDirectory` is omitted, the module uses `PSIGN_CERT_STORE` and then `~\.psign\cert-store`.

`Set-PsignSignature` supports `-IncludeChain Signer|NotRoot|All` (default `NotRoot`), optional `-ChainCertificatePath`, `-TimestampServer`, and `-TimestampHashAlgorithm Sha1|Sha256|Sha384|Sha512`. `-SkipSigned` leaves PE/WinMD files with an intact embedded Authenticode signature unchanged, while unsigned files still sign normally and corrupt existing signatures fail instead of being silently skipped.

Cloud signing is available through Azure Key Vault parameters (`-AzureKeyVaultUrl`, `-AzureKeyVaultCertificate`, and access token, managed identity, or client credentials) or Azure Artifact Signing / Trusted Signing parameters (`-ArtifactSigningEndpoint`, account/profile, and access token, managed identity, or client credentials). The portable module native library is built with both cloud-signing feature sets.

## Explicit trust

`Get-PsignSignature` validates digest binding by default and does not claim OS trust. Explicit portable trust can be requested with anchors:

```powershell
Get-PsignSignature -LiteralPath .\tool.exe -TrustedCertificate $rootCertificate
Get-PsignSignature -LiteralPath .\tool.exe -TrustedCertificatePath .\root.cer
Get-PsignSignature -LiteralPath .\tool.exe -AnchorDirectory .\anchors
Get-PsignSignature -LiteralPath .\tool.exe -TrustedCertificate $rootCertificate -AsOf (Get-Date) -RevocationMode Off
```

### Azure Artifact Signing

Artifact Signing validation replaces anchors with the pinned Microsoft Identity Verification Root CA 2020 (signer and timestamp chains). It requires the certificate-profile identity EKU and checks certificate validity at the trusted timestamp. It is the same policy as `psign-tool verify --artifact-signing…`. Generic trust parameters (`-TrustedCertificate`, `-AnchorDirectory`, `-AuthRootCab`) cannot be combined with it, and AuthRoot is not downloaded.

```powershell
# Publisher ID (certificate profile EKU suffix) of the signer; no trust decision:
Get-PsignArtifactSigningPublisherId .\tool.exe
Get-PsignArtifactSigningPublisherId -Certificate $signerCertificate

# Azure Artifact Signing validation pinned to Microsoft's root and to one certificate profile:
Test-PsignArtifactSigning .\tool.exe -PublisherId 285218949.549339218.252840042.443064405
Get-PsignSignature .\tool.exe -ArtifactSigningPublisherId 285218949.549339218.252840042.443064405
```

Every result exposes `ArtifactSigning` (decoded identity) and `ArtifactSigningPublisherId`. Validated results also carry `ArtifactSigningVerification` (root thumbprint, timestamp time). See [artifact-signing-validation.md](artifact-signing-validation.md).

The output object is portable-specific, but its compatibility properties mirror the built-in Authenticode shape: `Status` is a `System.Management.Automation.SignatureStatus`, `SignatureType` is a `System.Management.Automation.SignatureType`, and `SignerCertificate`, `TimeStamperCertificate`, `StatusMessage`, `Path`, `IsOSBinary`, and `SubjectAlternativeName` are exposed by the same names. Portable-specific details remain available through `Format`, `PortableStatus`, `TrustStatus`, `PortableTrustStatus`, `TimestampKinds`, `TimestampSigningTime`, `SignatureCount`, and `PortableDiagnostics`.

When trust is requested, the output object's `TrustStatus` is `Valid` or `NotTrusted`, while `Status` continues to report the overall portable signature result. Timestamped signatures expose `TimestampKinds`, `TimeStamperCertificate`, and `TimestampSigningTime` when the portable timestamp parser can extract the signing date.

Trust verification is offline by default. `-OnlineAia` enables issuer retrieval, `-OnlineOcsp` enables OCSP checks, and `-RevocationMode Off|BestEffort|Require` controls revocation enforcement in the portable trust engine.

## PowerShell execution-policy publisher trust

`Test-PsignModule -RequireTrustedPublisher` models the Windows PowerShell execution-policy behavior documented in Jordan Borean's [PowerShell code-signing notes](https://gist.github.com/jborean93/f9029a6561916e368bd23fc47757b4c8). In portable mode, the file-backed certificate store maps the relevant Windows stores as:

| Windows store | Portable store | Purpose |
| --- | --- | --- |
| `Cert:\CurrentUser\TrustedPublisher` | `pcert:\CurrentUser\TrustedPublisher` | Trusted leaf signing certificates |
| `Cert:\LocalMachine\TrustedPublisher` | `pcert:\LocalMachine\TrustedPublisher` | Machine-wide trusted leaf signing certificates |
| `Cert:\CurrentUser\Disallowed` | `pcert:\CurrentUser\Disallowed` | Leaf signers rejected by "Never run" |
| `Cert:\LocalMachine\Disallowed` | `pcert:\LocalMachine\Disallowed` | Machine-wide disallowed signers |

Publisher trust and chain trust are separate, matching the Windows behavior in those notes: the final signing certificate must be in `TrustedPublisher`, and the signature chain must still terminate in a trusted root supplied through `-TrustedCertificate`, `-TrustedCertificatePath`, `-AnchorDirectory`, `-AuthRootCab`, or the AuthRoot cache. `pcert:\...\Trust` is not used as a trusted-publisher fallback.

## Supported portable formats

The current PowerShell test suite covers command metadata compatibility plus signing and validation through the module surface for:

- PE files
- CAB archives
- MSI/MSP installers
- Devolutions ZIP Authenticode packages
- NuGet and symbol NuGet packages (`.nupkg`, `.snupkg`)
- VSIX packages
- ClickOnce manifests (`.manifest`, `.application`, `.vsto`)
- App Installer descriptors with detached `.p7` companions
- PowerShell scripts, including `.ps1xml` XML marker signatures
- PowerShell module directories
- MSIX/AppX packages

The suite now runs under **Pester 5**, while preserving the existing end-to-end smoke coverage. Signature inspection validates portable digest binding and signature structure. Explicit trust verification is currently implemented for PE, CAB, MSI/MSP, Devolutions ZIP Authenticode, and PowerShell script signatures.

## Build, test, and package

```powershell
pwsh -File .\PowerShell\build.ps1 -Configuration Release
pwsh -File .\PowerShell\tests\Invoke-PortableSignatureTests.ps1 -Configuration Release
pwsh -File .\PowerShell\package.ps1 -Configuration Release
```

The build publishes `dotnet/Devolutions.Psign.PowerShell` and its managed dependencies (`Devolutions.Psign.Core.dll`, `Devolutions.Psign.Verification.dll`, `Devolutions.Psign.Signing.dll`) into `lib\net8.0`. No Rust toolchain is needed and there is no per-RID `runtimes` folder. The cmdlets call `PortableCoreJson` in-process with the same JSON request / response contract as the Rust `psign-core` FFI ([portable-core-ffi.md](portable-core-ffi.md)); the C# port is differential-tested against the Rust implementation (see `dotnet/PORTING.md`). The package script validates the module manifest, publishes to a temporary local repository, saves the generated module package, imports it, and confirms the cmdlets are exported.

Release packaging can also sign the staged module payload before creating the `.nupkg`. The release workflow Authenticode-signs the module manifest, root script module, format file, and managed assemblies with `Set-PsignSignature`, then verifies them through the built `Devolutions.Psign` module. The packaging helper accepts Azure Key Vault or Azure Artifact Signing parameters; the release workflow currently supplies Azure Key Vault secrets. The release ZIP remains only a transport archive for those signed files; it is not signed as a custom ZIP Authenticode package.

## Migrating from built-in Authenticode cmdlets

The portable module cmdlets (`Get-PsignSignature`, `Set-PsignSignature`) are designed as near drop-in replacements for `Get-AuthenticodeSignature` and `Set-AuthenticodeSignature`. The following table shows common migration patterns:

| Built-in | Portable equivalent |
| --- | --- |
| `Get-AuthenticodeSignature -LiteralPath .\f.exe` | `Get-PsignSignature -LiteralPath .\f.exe` |
| `Set-AuthenticodeSignature -LiteralPath .\f.exe -Certificate $cert` | `Set-PsignSignature -LiteralPath .\f.exe -Certificate $cert` |
| `$sig.Status -eq [SignatureStatus]::Valid` | Same — `Status` is typed as `SignatureStatus` |
| `$sig.SignatureType -eq [SignatureType]::Authenticode` | Same — `SignatureType` is typed as `SignatureType` |
| `$sig.SignerCertificate.Thumbprint` | Same |
| `$sig.TimeStamperCertificate` | Same |

### Output property compatibility

| Property | Type | Notes |
| --- | --- | --- |
| `Status` | `System.Management.Automation.SignatureStatus` | Enum-typed; same values as built-in. |
| `StatusMessage` | `string` | Free-text description of the result. |
| `SignatureType` | `System.Management.Automation.SignatureType` | `None`, `Authenticode`, or `Catalog`. |
| `SignerCertificate` | `X509Certificate2?` | Decoded from CMS signer. |
| `TimeStamperCertificate` | `X509Certificate2?` | Decoded from timestamp CMS counter-signature. |
| `IsOSBinary` | `bool` | Always `false` — no OS catalog lookup. |
| `SubjectAlternativeName` | `string[]?` | Extracted from signer certificate SAN extension. |
| `Path` | `string` | Input file path. |

Scripts that test `$sig.Status -eq 'Valid'` or `$sig.Status -eq [SignatureStatus]::Valid` continue to work because PowerShell coerces between strings and enums.

### Portable-only properties

These additional properties are available on the output object and have no built-in equivalent:

- `Format` — file format string (e.g. `PE`, `Cab`, `Msi`, `Catalog`, `NuGet`).
- `PortableStatus` / `PortableTrustStatus` — string accessors for raw status values.
- `TrustStatus` — explicit trust result (`SignatureStatus?`); only populated when trust anchors are supplied.
- `SignatureCount`, `SignerIndex`, `EmbeddedCertificateCount` — multi-signature detail.
- `DigestAlgorithm` — OID or name of the Authenticode digest.
- `TimestampKinds`, `TimestampSigningTime` — timestamp protocol detail.
- `PortableDiagnostics` — diagnostic messages from the portable verification engine.
- `Content` — signed content bytes (content-mode signing only).

### Intentional behavioral differences

| Behavior | Built-in | Portable |
| --- | --- | --- |
| Trust evaluation | Delegates to `WinVerifyTrust` / OS trust store | Validates digest binding; trust is opt-in via anchors |
| Directory inputs | Rejected as containers | Recursively processed as PowerShell module trees |
| Content signing (`Set-`) | Exposes metadata but throws `NotImplementedException` | Fully implemented, returns signed bytes |
| Non-exportable private keys | Works via CNG provider | Fails; use file-backed keys, PFX, or portable cert store |
| Catalog member lookup | Reports `SignatureType = Catalog` for catalog-protected files | Reports catalog format only for `.cat` files directly |
| SHA1 signing | Accepted by Windows CryptoAPI | Not supported; minimum is SHA-256 |
| `-HashAlgorithm` values | Arbitrary string (resolved by CNG) | `Sha256`, `Sha384`, `Sha512` (validated) |

### Parameter alias compatibility

- `-LiteralPath` accepts aliases `PSPath` and `LP` (matching built-in).
- `-FilePath` accepts alias `Path` (additive, not present on built-in but commonly piped).
- `-SourcePathOrExtension` and `-Content` have the same pipeline binding and validation attributes as the built-in content parameter set.
