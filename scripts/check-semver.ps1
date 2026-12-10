#requires -Version 7.0
<#
.SYNOPSIS
Checks a release version against the previous release for Rust crates and NuGet packages.

.DESCRIPTION
Finds the previous release tag (highest stable vX.Y.Z tag lower than -Version), derives the
Cargo SemVer release type of the bump (0.y.z: a y bump is breaking), and runs
`cargo semver-checks` on every publishable workspace crate.

The managed NuGet libraries (Devolutions.Psign.Core, Devolutions.Psign.Signing, Devolutions.Psign.WebSign) follow the same
rules: they are packed with .NET SDK package validation against the previous release on
nuget.org. Removed or changed APIs require a major release; additions require a minor release.

Crates and packages that did not exist in the previous release have no baseline and are skipped.

With -Suggest, prints the smallest version the current source allows instead of checking one.

.EXAMPLE
pwsh ./scripts/check-semver.ps1 -Version 0.11.0

.EXAMPLE
pwsh ./scripts/check-semver.ps1 -Suggest
#>
[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Check')]
    [string]$Version,

    [Parameter(Mandatory = $true, ParameterSetName = 'Suggest')]
    [switch]$Suggest,

    # Previous release tag to compare against; defaults to the highest stable release tag below -Version.
    [string]$Baseline
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function ConvertTo-SemVer {
    param([Parameter(Mandatory = $true)][string]$Text)

    $value = if ($Text.StartsWith('v')) { $Text.Substring(1) } else { $Text }
    $parsed = $null
    if (-not [System.Management.Automation.SemanticVersion]::TryParse($value, [ref]$parsed)) {
        throw "Invalid version: $Text (expected 1.2.3 or 1.2.3-suffix)."
    }
    $parsed
}

function Get-ReleaseTags {
    $tags = @(git -C $repoRoot tag --list 'v*')
    if ($LASTEXITCODE -ne 0) {
        throw "git tag failed with exit code $LASTEXITCODE."
    }

    foreach ($tag in $tags) {
        if ($tag -match '^v\d+\.\d+\.\d+$') {
            [pscustomobject]@{ Tag = $tag; Version = ConvertTo-SemVer $tag }
        }
    }
}

# Cargo SemVer: the left-most non-zero component is the "major" one.
function Get-ReleaseType {
    param(
        [Parameter(Mandatory = $true)]$From,
        [Parameter(Mandatory = $true)]$To
    )

    if ($To.Major -ne $From.Major) { return 'major' }
    if ($From.Major -eq 0) {
        if ($To.Minor -ne $From.Minor) { return 'major' }
        if ($From.Minor -eq 0) { return 'major' }
        return 'minor'
    }
    if ($To.Minor -ne $From.Minor) { return 'minor' }
    'patch'
}

function Get-NextVersion {
    param(
        [Parameter(Mandatory = $true)]$From,
        [Parameter(Mandatory = $true)][ValidateSet('major', 'minor', 'patch')][string]$ReleaseType
    )

    if ($From.Major -eq 0) {
        if ($From.Minor -eq 0) { return "0.0.$($From.Patch + 1)" }
        if ($ReleaseType -eq 'major') { return "0.$($From.Minor + 1).0" }
        return "0.$($From.Minor).$($From.Patch + 1)"
    }

    switch ($ReleaseType) {
        'major' { "$($From.Major + 1).0.0" }
        'minor' { "$($From.Major).$($From.Minor + 1).0" }
        'patch' { "$($From.Major).$($From.Minor).$($From.Patch + 1)" }
    }
}

function Get-PublishableCrates {
    $json = cargo metadata --no-deps --format-version 1 --manifest-path (Join-Path $repoRoot 'Cargo.toml') --locked
    if ($LASTEXITCODE -ne 0) {
        throw "cargo metadata failed with exit code $LASTEXITCODE."
    }

    $metadata = $json | ConvertFrom-Json
    foreach ($package in $metadata.packages) {
        # `publish = false` is reported as an empty registry list.
        if ($null -eq $package.publish -or @($package.publish).Count -gt 0) {
            [pscustomobject]@{ Name = $package.name; Version = $package.version }
        }
    }
}

function Test-CrateInRevision {
    param(
        [Parameter(Mandatory = $true)][string]$Crate,
        [Parameter(Mandatory = $true)][string]$Revision
    )

    $pattern = '^name\s*=\s*"{0}"' -f [regex]::Escape($Crate)
    git -C $repoRoot grep -q -E $pattern $Revision -- '*Cargo.toml' 2>$null
    $LASTEXITCODE -eq 0
}

function Invoke-SemverChecks {
    param(
        [Parameter(Mandatory = $true)][string[]]$Crates,
        [Parameter(Mandatory = $true)][string]$Revision,
        [Parameter(Mandatory = $true)][string]$ReleaseType
    )

    $arguments = @('semver-checks', 'check-release', '--baseline-rev', $Revision, '--release-type', $ReleaseType)
    foreach ($crate in $Crates) {
        $arguments += @('--package', $crate)
    }

    Write-Host "cargo $($arguments -join ' ')"
    Push-Location $repoRoot
    try {
        $output = & cargo @arguments 2>&1 | ForEach-Object { "$_" }
        $exitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }

    $output | ForEach-Object { Write-Host $_ }
    [pscustomobject]@{ ExitCode = $exitCode; Output = ($output -join "`n") }
}

$releaseTypeRank = @{ patch = 0; minor = 1; major = 2 }

# Managed libraries published to nuget.org. Devolutions.Psign.Tool wraps the native CLI and has no managed API.
$dotnetPackages = @('Devolutions.Psign.Core', 'Devolutions.Psign.Signing', 'Devolutions.Psign.WebSign')

function Test-NuGetPackageVersion {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Version
    )

    $uri = "https://api.nuget.org/v3-flatcontainer/$($Id.ToLowerInvariant())/index.json"
    try {
        $index = Invoke-RestMethod -Uri $uri
    }
    catch {
        $response = $_.Exception.PSObject.Properties['Response']
        if ($response -and $response.Value -and [int]$response.Value.StatusCode -eq 404) {
            return $false
        }
        throw
    }
    @($index.versions) -contains $Version.ToLowerInvariant()
}

# Packs the project with SDK package validation against the baseline from nuget.org and returns
# the API compatibility diagnostics. Strict mode also reports additions.
function Invoke-PackageValidation {
    param(
        [Parameter(Mandatory = $true)][string]$Project,
        [Parameter(Mandatory = $true)][string]$PackageVersion,
        [Parameter(Mandatory = $true)][string]$BaselineVersion,
        [switch]$Strict
    )

    $outputDir = Join-Path $repoRoot ('target/semver-nuget/' + [guid]::NewGuid().ToString('N'))
    $arguments = @(
        'pack', $Project, '-c', 'Release', '-o', $outputDir, '-nologo', '-tl:off',
        '-consoleLoggerParameters:NoSummary;ForceNoAlign',
        "-p:Version=$PackageVersion",
        '-p:EnablePackageValidation=true',
        "-p:PackageValidationBaselineVersion=$BaselineVersion"
    )
    if ($Strict) {
        $arguments += '-p:EnableStrictModeForBaselineValidation=true'
    }

    Write-Host "dotnet $($arguments -join ' ')"
    # Package validation is incremental; without its semaphore a re-run (e.g. strict mode) would be skipped.
    $objDir = Join-Path (Split-Path -Parent $Project) 'obj'
    if (Test-Path -LiteralPath $objDir) {
        Get-ChildItem -LiteralPath $objDir -Recurse -File -Filter 'Microsoft.NET.ApiCompat.ValidatePackage.semaphore' |
            Remove-Item -Force
    }
    try {
        $output = & dotnet @arguments 2>&1 | ForEach-Object { "$_" }
        $exitCode = $LASTEXITCODE
    }
    finally {
        if (Test-Path -LiteralPath $outputDir) {
            Remove-Item -LiteralPath $outputDir -Recurse -Force
        }
    }

    $diagnostics = @($output | Where-Object { $_ -match 'error (CP|PKV)\d{4}' } | Sort-Object -Unique)
    if ($exitCode -ne 0 -and $diagnostics.Count -eq 0) {
        $output | ForEach-Object { Write-Host $_ }
        throw "dotnet pack failed for $Project with exit code $exitCode."
    }

    # Strict mode requires identical assembly versions, which a release never has.
    @($diagnostics | Where-Object { $_ -notmatch 'error CP0003' })
}

# Returns the smallest release type the managed API changes require: removals or signature changes
# are 'major', additions are 'minor'. Additions are only probed when -ReleaseType is 'patch'.
function Get-DotnetRequiredReleaseType {
    param(
        [Parameter(Mandatory = $true)][string]$Package,
        [Parameter(Mandatory = $true)][string]$PackageVersion,
        [Parameter(Mandatory = $true)][string]$BaselineVersion,
        [Parameter(Mandatory = $true)][string]$ReleaseType
    )

    $project = Join-Path $repoRoot "dotnet/src/$Package/$Package.csproj"
    $breaking = @(Invoke-PackageValidation -Project $project -PackageVersion $PackageVersion -BaselineVersion $BaselineVersion)
    if ($breaking.Count -gt 0) {
        $breaking | ForEach-Object { Write-Host $_ }
        return 'major'
    }
    if ($ReleaseType -ne 'patch') {
        return 'minor'
    }

    $additions = @(Invoke-PackageValidation -Project $project -PackageVersion $PackageVersion -BaselineVersion $BaselineVersion -Strict)
    if ($additions.Count -gt 0) {
        $additions | ForEach-Object { Write-Host $_ }
        return 'minor'
    }
    'patch'
}

cargo semver-checks --version *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'cargo-semver-checks is not installed. Install it with: cargo install cargo-semver-checks --locked'
}

$releaseTags = @(Get-ReleaseTags)
$target = if ($Suggest) { $null } else { ConvertTo-SemVer $Version }

if ($target) {
    $newer = @($releaseTags | Where-Object { $_.Version -gt $target })
    if ($newer.Count -gt 0) {
        throw "Version $target is lower than existing release $(($newer | Sort-Object Version | Select-Object -Last 1).Tag)."
    }
}

if ($Baseline) {
    $baselineVersion = ConvertTo-SemVer $Baseline
    $baselineTag = $Baseline
}
else {
    $candidates = @($releaseTags | Where-Object { -not $target -or $_.Version -lt $target } | Sort-Object Version)
    if ($candidates.Count -eq 0) {
        Write-Warning 'No previous release tag found (run `git fetch --tags`); nothing to compare against.'
        return
    }
    $baselineTag = $candidates[-1].Tag
    $baselineVersion = $candidates[-1].Version
}

if ($target -and $target -le $baselineVersion) {
    throw "Version $target must be greater than the previous release $baselineTag."
}

$crates = @(Get-PublishableCrates)
$checked = @()
foreach ($crate in $crates) {
    if (Test-CrateInRevision -Crate $crate.Name -Revision $baselineTag) {
        $checked += $crate.Name
    }
    else {
        Write-Host "$($crate.Name): not in $baselineTag; new crate, no baseline to check."
    }
}

$baselinePackageVersion = $baselineVersion.ToString()
$dotnetChecked = @()
foreach ($package in $dotnetPackages) {
    if (Test-NuGetPackageVersion -Id $package -Version $baselinePackageVersion) {
        $dotnetChecked += $package
    }
    else {
        Write-Host "${package}: $baselinePackageVersion is not on nuget.org; no baseline to check."
    }
}

if ($dotnetChecked.Count -gt 0) {
    dotnet --version *> $null
    if ($LASTEXITCODE -ne 0) {
        throw 'The .NET SDK is required to validate the NuGet packages against the previous release.'
    }
}

if ($Suggest) {
    $minimum = 'patch'
    if ($checked.Count -gt 0) {
        $result = Invoke-SemverChecks -Crates $checked -Revision $baselineTag -ReleaseType 'patch'
        if ($result.ExitCode -ne 0) {
            if ($result.Output -match 'requires new (major|minor) version') {
                $minimum = $Matches[1]
            }
            else {
                throw "cargo semver-checks failed with exit code $($result.ExitCode)."
            }
        }
    }

    $packageVersion = Get-NextVersion -From $baselineVersion -ReleaseType 'major'
    foreach ($package in $dotnetChecked) {
        if ($minimum -eq 'major') { break }
        $required = Get-DotnetRequiredReleaseType -Package $package -PackageVersion $packageVersion -BaselineVersion $baselinePackageVersion -ReleaseType 'patch'
        Write-Host "${package}: requires a $required release."
        if ($releaseTypeRank[$required] -gt $releaseTypeRank[$minimum]) {
            $minimum = $required
        }
    }

    $suggested = Get-NextVersion -From $baselineVersion -ReleaseType $minimum
    $current = ConvertTo-SemVer ($crates | Select-Object -First 1).Version
    Write-Host "Previous release: $baselineTag"
    Write-Host "Required bump: $minimum"
    Write-Host "Suggested version: $suggested"
    if ($current -gt $baselineVersion -and $current -ge (ConvertTo-SemVer $suggested)) {
        Write-Host "Current workspace version $current is unreleased and already satisfies the required bump."
    }
    return
}

$releaseType = Get-ReleaseType -From $baselineVersion -To $target
Write-Host "Previous release: $baselineTag; $baselineVersion -> $target is a $releaseType release (Cargo SemVer)."

$violations = @()
if ($checked.Count -eq 0) {
    Write-Host 'No published crates to check.'
}
else {
    $result = Invoke-SemverChecks -Crates $checked -Revision $baselineTag -ReleaseType $releaseType
    if ($result.ExitCode -ne 0) {
        $violations += 'Rust crates (see the cargo semver-checks report above)'
    }
}

if ($releaseType -eq 'major') {
    Write-Host 'Major release: NuGet package API changes are allowed.'
}
elseif ($dotnetChecked.Count -eq 0) {
    Write-Host 'No published NuGet packages to check.'
}
else {
    foreach ($package in $dotnetChecked) {
        $required = Get-DotnetRequiredReleaseType -Package $package -PackageVersion $target.ToString() -BaselineVersion $baselinePackageVersion -ReleaseType $releaseType
        if ($releaseTypeRank[$required] -gt $releaseTypeRank[$releaseType]) {
            $violations += "$package (requires a $required release; see the package validation errors above)"
        }
        else {
            Write-Host "${package}: API changes are compatible with a $releaseType release."
        }
    }
}

if ($violations.Count -gt 0) {
    throw "Version $target violates semantic versioning against ${baselineTag}: $($violations -join '; '). Run scripts/check-semver.ps1 -Suggest for the minimum version."
}

Write-Host "Version $target satisfies semantic versioning against $baselineTag."
