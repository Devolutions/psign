# ML-DSA Authenticode test fixtures

These are public, **test-only** fixtures for pure ML-DSA (FIPS 204) Authenticode. They cover the parameter sets that
AD CS offers for code signing. See [`docs/ml-dsa-authenticode.md`](../../../docs/ml-dsa-authenticode.md).

| Path | Contents |
|------|----------|
| `pki/<set>-root-ca.crt` / `.pfx` | Self-signed ML-DSA root CA, valid for 30 years. The certificate signature is `id-ml-dsa-*`. |
| `pki/<set>-code-signing.crt` / `.key` / `.pfx` | Code-signing leaf (EKU `1.3.6.1.5.5.7.3.3`) issued by that root. `.key` is an unencrypted PKCS#8 PEM in the RFC 9881 seed form. `.pfx` bundles the leaf, the key (PBES2 AES-256) and the root. |
| `unsigned/<set>-sample.msix` | MSIX source whose `Publisher` matches the leaf subject. |
| `signed/<set>/` | psign portable signatures over PE, CAB, MSI, PowerShell, VBScript, JScript, WSF, WIM, ESD, ZIP, NuGet and MSIX, a re-signed catalog file (`resigned-sample.cat`) and a generic catalog built from `member.sys` (`sample.cat`). |
| `native/<set>-signtool-*` | Windows SDK 10.0.26100 `signtool sign /f <set>-code-signing.pfx` output from Windows 11 build 26200, over PE, CAB, MSI, VBScript, JScript, WSF, WIM and a catalog. |
| `ml-dsa-fixtures.json` | Inventory with source, digest, sizes, SHA-256 hashes and reproducibility. |

The digest algorithm for each parameter set:

| Parameter set | Digest |
|---------------|--------|
| ML-DSA-44 | SHA-256 |
| ML-DSA-65 | SHA-384 |
| ML-DSA-87 | SHA-512 |

The PFX password is public and test-only: `MlDsaCodeSign123!`. Do not use this PKI for production signing.

## Reproducibility

psign signs with deterministic ML-DSA. Re-signing an entry marked `"reproducible": true` from its `source` with the
committed key gives the same bytes; `tests/ml_dsa_fixtures.rs` checks this.

These entries are not reproducible:

- **NuGet**: the signature carries a signing time.
- **Native signtool**: Windows signs with hedged ML-DSA.

## Regenerating

Regenerate from the repository root on Windows:

```powershell
cargo build -p psign --bin psign-tool
pwsh -NoProfile -File .\scripts\ci\build-ml-dsa-authenticode-fixtures.ps1
```

Without `-RegeneratePki`, the script keeps the PKI, re-signs the reproducible entries, and keeps the existing NuGet and
native files. With `-RegeneratePki` it mints a new PKI, so delete `native/` first so that signtool re-signs it. Review
and commit the refreshed manifest together with the files.
