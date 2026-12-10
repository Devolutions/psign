# Agent guide — psign

This repository is a **Rust port** of the Windows SDK **`signtool.exe`** (Authenticode sign / verify / timestamp / remove, plus related flows). Portable digest logic mirrors inbox SIP hashing where implemented; the full CLI depends on Win32 (**`WinVerifyTrust`**, **`SignerSignEx3`**, CryptSIP).

The project is **dual-language**: `dotnet/` holds a pure C# implementation of the whole **portable** stack (no P/Invoke), tested byte-for-byte against the Rust tool. Behaviour changes to the portable Rust code should be mirrored in C# (see **`dotnet/PORTING.md`**).

Canonical repository: <https://github.com/Devolutions/psign>.

## Workspace layout

| Area | Path | Notes |
|------|------|--------|
| Root package (unified CLI + lib) | `Cargo.toml` (package **`psign`**, `publish = false`) | **`psign-tool`** dispatches to Win32 code on Windows or portable Rust paths via `--mode` and `src/portable_cli.rs`; **`windows`** crate feature deps stay under **`cfg(windows)`**. |
| Portable core library | `crates/psign-core` (published crate **`psign-core`**) | Mirrors `Devolutions.Psign.Core`: SIP/format digests, OPC/VSIX/NuGet primitives, CMS/PKCS#7 inspection, and portable Authenticode / Artifact Signing / MSIX trust verification — no `reqwest` or signing-provider code. |
| Portable signing library | `crates/psign-signing` (published crate **`psign-signing`**) | Mirrors `Devolutions.Psign.Signing`: builds on `psign-core` with portable signing/embedding, PKCS#12/cert-store loading, test PKI, and feature-gated `timestamp-http`, `azure-kv`, and `artifact-signing` REST clients. |
| WebSign library | `crates/psign-websign` (published crate **`psign-websign`**) | Mirrors `Devolutions.Psign.WebSign`: self-contained WebSign (Ed25519 PE signatures bound to a domain key record) format, signing, offline verification, and the feature-gated `http` key-record fetch; no dependency on the other crates. |
| Portable C FFI | `crates/psign-ffi` (`publish = false`) | Thin JSON C ABI `cdylib` (`psign_ffi`) over `psign-signing` used by C# differential tests. |
| Win32 implementation | `src/win/` | Verify, sign, timestamp, catalog, detached PKCS#7, etc. |
| argv / response files | `src/native_argv.rs`, `src/response_argv.rs` | Shared by unified CLI and portable-mode builds. |
| C# implementation | `dotnet/` (`Devolutions.Psign.slnx`) | `Devolutions.Psign.Core` (formats, digests, CMS read model, verification), `Devolutions.Psign.Signing`, `Devolutions.Psign.WebSign`, `Devolutions.Psign.Cli` (managed `psign-tool`), `Devolutions.Psign.Tests` (xUnit + Rust differential tests). `dotnet/Devolutions.Psign.PowerShell` (the `Devolutions.Psign` PowerShell module, built by `PowerShell/build.ps1`) runs on `Devolutions.Psign.Signing` with no native library. |
| CI / parity scripts | `scripts/`, `.github/workflows/` | Windows parity harnesses, Unix portable validation, corpus builders, and dependency graph generation. |

**Important:** **`default-members`** include the root **`psign`** package plus all workspace crates under **`crates/`**. A bare **`cargo build`** at the repo root builds the unified **`psign-tool`** executable from **`src/main.rs`**; portable functionality is invoked through **`psign-tool portable ...`**.

## Commands agents should run

**After substantive edits**

```text
cargo fmt --all
cargo clippy --workspace --all-targets --locked
cargo test --workspace --locked
```

For C# changes (and Rust changes to portable behaviour), also run:

```text
cargo build -p psign --bin psign-tool --locked
dotnet build dotnet/Devolutions.Psign.slnx
dotnet test dotnet/src/Devolutions.Psign.Tests
```

The differential tests use `target/debug/psign-tool` (or `PSIGN_RUST_TOOL`); tests that compare against the Rust FFI need `PSIGN_RUST_FFI` pointing at a `psign_ffi` library built with `cargo build -p psign-ffi --features "azure-kv artifact-signing"`. Missing tools make those tests skip.

On Linux/macOS, match **`ci-unix`** by running **`bash scripts/linux-portable-validation.sh`**. It covers fmt check, metadata **`--locked`**, strict clippy for `psign-core`, `psign-signing` (minimal and all features), `psign-websign` (with and without `http`), `psign-ffi`, and `psign`, unit/integration tests, **`cli_pe_digest`**, and **`psign --lib`**.

**Windows-only parity** (when changing verify/sign/timestamp behavior): build **`psign`** and run **`scripts/run-parity-diff.ps1`** or **`scripts/ci/run-exhaustive-parity-ci.ps1`** with env vars described in **`docs/ci-parity.md`**.

**Version bumps:** only through **`pwsh ./scripts/bump-version.ps1 -Version <version>`**, which enforces semantic versioning for the Rust crates (**`cargo-semver-checks`**) and the managed NuGet libraries (.NET SDK package validation) against the previous release via **`scripts/check-semver.ps1`**. Follow **`.github/skills/bump-version/SKILL.md`**.

## Documentation map

| Doc | Purpose |
|-----|---------|
| **`docs/windows-signing-components.md`** | Reference map of **`signtool.exe`**, **`mssign32`**, **`WINTRUST`**, SIP DLLs, **`imagehlp`**; includes a mermaid relationship diagram. |
| **`docs/rust-sip-architecture.md`** | Rust SIP digest add-ons vs OS SIP. |
| **`docs/rust-sip-gaps.md`** | Known limitations (MSIX sign gap, `/ph`, PKCS#7 encode, VBA, encrypted MSIX, …). |
| **`docs/rust-sip-spec-refs.md`** | Spec links + PE page-hash / **`SignerSignEx3`** notes. |
| **`docs/ci-parity.md`** | CI steps, **`PSIGN_*`** env vars, parity gates. |
| **`docs/gap-analysis-signing-platforms.md`** | Current feature gaps vs native **`signtool`**, AzureSignTool, and Azure Artifact Signing. |
| **`docs/linux-signing-pipelines.md`** | Linux / portable verify, REST hash-sign, and hybrid embed workflows. |
| **`docs/migration-azuresigntool.md`** | Migration notes for AzureSignTool-style Key Vault signing. |
| **`docs/migration-artifact-signing.md`** | Migration notes for Azure Artifact Signing / Trusted Signing. |
| **`docs/ml-dsa-authenticode.md`** | Pure ML-DSA-44/65/87 (FIPS 204) Authenticode: RFC 9881/9882 encodings, key/PFX formats, Windows interop, unsupported paths (XMLDSig, remote signers). |
| **`docs/composite-ml-dsa-authenticode.md`** | Composite ML-DSA (RFC 10073 / RFC 10082) Authenticode: supported ML-DSA + RSA/ECDSA algorithms, digest rule, key formats, Windows 26200 interop. |
| **`docs/websign.md`** | WebSign (Ed25519 PE signatures bound to a domain key record): `websign-*` commands, payload and carriers, key records, online verification, ordering with Authenticode. |
| **`docs/artifact-signing-validation.md`** | Artifact Signing verification: publisher ID (certificate profile EKU) encoding, pinned Microsoft root CAs, validation algorithm. |
| **`docs/roadmap-authenticode-linux.md`** | Unix/portable subset and **`psign-tool portable`**. |
| **`docs/authenticode-trust-stack.md`** | Portable trust crate split (picky vs digest vs CMS). |
| **`docs/authroot-linux-verify.md`** | Anchor dir + AuthRoot CAB usage on Linux. |
| **`docs/plan-linux-authenticode-trust-verify.md`** | Technical plan (CTL, test matrix, risks). |
| **`docs/psa-interoperability.md`** | Interop notes for PowerShell OpenAuthenticode and portable CMS behavior. |
| **`dotnet/README.md`**, **`dotnet/PORTING.md`** | C# packages, layout, build/test, and porting conventions (project boundaries, parity rules, shared helpers). |
| **`docs/psign-cli-matrix.json`** | Machine-checked native ↔ Rust CLI mapping (with **`psign-cli-matrix.md`** summary). |

Do **not** commit **`parity-output/`** or **`reversing/`** — they are **gitignored** (local parity JSON, **`psign-depgraph`** output, optional vendor DLL copies).

## Implementation conventions

- **Edition:** Rust **2024**.
- **Portable crypto / ASN.1:** Prefer existing crates (**`cms`**, **`authenticode`**, **`sha2`**, …) and patterns in **`psign-sip-digest`**.
- **Windows API:** Use the **`windows`** crate bindings already wired in **`src/win/`**; keep new FFI narrow and documented.
- **Parity:** Prefer extending **`scripts/run-parity-diff.ps1`** scenarios and/or corpus fixtures over one-off manual checks; **`documented_*`** classifications are allowed non-fatal rows when native limitations are intentional.

## PR / commit hygiene

- Keep changes scoped to the requested behavior; avoid drive-by refactors.
- Do not add tracked binaries, third-party analysis session databases, or parity JSON under ignored dirs.
- If you add user-facing flags, update **`docs/psign-cli-matrix.json`** (and generated/summary **`psign-cli-matrix.md`** if that file is maintained by hand in sync).
