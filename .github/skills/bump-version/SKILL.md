---
name: bump-version
description: Bump the psign release version (Rust crates, .NET packages, PowerShell module) with scripts/bump-version.ps1 while enforcing semantic versioning of the published Rust crates and NuGet libraries against the previous release. Use whenever asked to bump, set, or prepare the version for a release.
---

# Bump the psign version

All psign packages share one version. Never edit version numbers by hand; `scripts/bump-version.ps1` is the only supported way to change them.

## Steps

1. Make sure release tags are present: `git fetch --tags`.
2. Make sure `cargo semver-checks --version` works (otherwise run `cargo install cargo-semver-checks --locked`) and that the .NET SDK is installed.
3. Pick the version.
   - If the user gave one, use it.
   - Otherwise run `pwsh ./scripts/check-semver.ps1 -Suggest` and use the suggested version. If the user asked for a specific kind of bump (major, minor, patch), apply it to the previous release under Cargo SemVer (for `0.y.z`, a breaking bump is `0.(y+1).0`) and use the larger of that and the suggestion.
4. Run `pwsh ./scripts/bump-version.ps1 -Version <version>`. It runs `scripts/check-semver.ps1` first and changes no files if the bump is too small for the public API changes in `psign-core`, `psign-signing`, `Devolutions.Psign.Core` or `Devolutions.Psign.Signing`.
   - If the semver check fails, do not pass `-SkipSemverCheck`. Report the cargo-semver-checks findings or .NET package validation errors (`CP`/`PKV` codes) and the minimum version from `-Suggest`, and ask the user whether to use that version or revert the breaking change.
5. Verify with `pwsh ./scripts/bump-version.ps1 -Version <version> -Check`.
6. Review `git --no-pager diff --stat`, then commit as `chore: bump version to <version>`.

## Notes

- Cargo SemVer treats the left-most non-zero component as major: `0.10.0 -> 0.10.1` must be API compatible; `0.10.x -> 0.11.0` may break.
- Crates and NuGet packages that did not exist in the previous release have no baseline and are skipped.
- NuGet libraries are validated against the previous version on nuget.org: removed or changed APIs need a breaking bump, additions need a minor bump. `Devolutions.Psign.Tool` wraps the native CLI and has no managed API to check.
