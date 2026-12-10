param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [switch]$SkipCargoLock,

    [switch]$Check,

    # Skip the semantic versioning gate against the previous release (scripts/check-semver.ps1).
    [switch]$SkipSemverCheck
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")

if ($Version.StartsWith("v")) {
    $Version = $Version.Substring(1)
}

if ($Version -notmatch '^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$') {
    throw "Invalid version format: $Version (expected 1.2.3 or 1.2.3-suffix)."
}

if ($Check -and $SkipCargoLock) {
    throw "-Check cannot be combined with -SkipCargoLock."
}

if (-not $Check -and -not $SkipSemverCheck) {
    & (Join-Path $PSScriptRoot "check-semver.ps1") -Version $Version
}

function Set-FileText {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Text
    )

    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function Update-RequiredRegex {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Pattern,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Replacement,

        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    $text = [System.IO.File]::ReadAllText($Path)
    $regex = [regex]::new($Pattern)
    $count = $regex.Matches($text).Count
    if ($count -ne 1) {
        throw "Expected exactly one $Description match in $Path; found $count."
    }

    $updated = $regex.Replace(
        $text,
        [System.Text.RegularExpressions.MatchEvaluator] {
            param($match)
            & $Replacement $match
        },
        1
    )

    if ($Check) {
        if ($updated -ne $text) {
            throw "$Description in $Path does not match version $Version."
        }
        Write-Host "Verified $Description in $Path"
        return
    }

    if ($updated -ne $text) {
        Set-FileText -Path $Path -Text $updated
        Write-Host "Updated $Description in $Path"
    }
    else {
        Write-Host "$Description already set in $Path"
    }
}

function Update-WorkspaceCargoVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    Update-RequiredRegex `
        -Path $Path `
        -Pattern '(?ms)(^\[workspace\.package\].*?^version\s*=\s*")([^"]+)(")' `
        -Description "Cargo workspace package version" `
        -Replacement {
            param($match)
            "$($match.Groups[1].Value)$Version$($match.Groups[3].Value)"
        }

    foreach ($dep in @('psign-core', 'psign-signing', 'psign-websign')) {
        $escaped = [regex]::Escape($dep)
        Update-RequiredRegex `
            -Path $Path `
            -Pattern "(?m)^($escaped\s*=\s*\{[^\r\n]*version\s*=\s*`"?)([^`"\s,\}]+)(`"[^\r\n]*\})" `
            -Description "Cargo workspace dependency version ($dep)" `
            -Replacement {
                param($match)
                "$($match.Groups[1].Value)$Version$($match.Groups[3].Value)"
            }
    }
}

function Update-CargoPackageVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $text = [System.IO.File]::ReadAllText($Path)
    if ([regex]::IsMatch($text, '(?ms)^\[package\].*?^version\.workspace\s*=\s*true\b')) {
        if ($Check) {
            Write-Host "Verified workspace-inherited version in $Path"
        }
        return
    }

    Update-RequiredRegex `
        -Path $Path `
        -Pattern '(?ms)(^\[package\].*?^version\s*=\s*")([^"]+)(")' `
        -Description "Cargo package version" `
        -Replacement {
            param($match)
            "$($match.Groups[1].Value)$Version$($match.Groups[3].Value)"
        }
}

function Update-PowerShellModuleManifestVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ($Version -notmatch '^(\d+\.\d+\.\d+)([-.](.+))?$') {
        throw "Invalid PowerShell module version format: $Version"
    }

    $moduleVersion = $Matches[1]
    $prerelease = $Matches[3]

    Update-RequiredRegex `
        -Path $Path `
        -Pattern "(?m)^(\s*ModuleVersion\s*=\s*')([^']+)(')" `
        -Description "PowerShell module version" `
        -Replacement {
            param($match)
            "$($match.Groups[1].Value)$moduleVersion$($match.Groups[3].Value)"
        }

    $text = [System.IO.File]::ReadAllText($Path)
    if ($prerelease) {
        $prereleasePattern = "(?m)^(\s*Prerelease\s*=\s*')([^']*)(')"
        if ([regex]::IsMatch($text, $prereleasePattern)) {
            Update-RequiredRegex `
                -Path $Path `
                -Pattern $prereleasePattern `
                -Description "PowerShell module prerelease" `
                -Replacement {
                    param($match)
                    "$($match.Groups[1].Value)$prerelease$($match.Groups[3].Value)"
                }
            return
        }

        if ($Check) {
            throw "PowerShell module prerelease in $Path does not match version $Version."
        }

        $regex = [regex]::new('(?m)^(\s*)PSData\s*=\s*@\{(\r?\n)')
        $script:replaceCount = 0
        $updated = $regex.Replace(
            $text,
            [System.Text.RegularExpressions.MatchEvaluator] {
                param($match)
                $script:replaceCount++
                $indent = $match.Groups[1].Value
                "$($indent)PSData = @{$($match.Groups[2].Value)$($indent)    Prerelease = '$prerelease'$($match.Groups[2].Value)"
            },
            1
        )
        $count = $script:replaceCount
        $script:replaceCount = 0

        if ($count -ne 1) {
            throw "Expected exactly one PowerShell module PSData match in $Path; found $count."
        }

        Set-FileText -Path $Path -Text $updated
        Write-Host "Added PowerShell module prerelease in $Path"
        return
    }

    $regex = [regex]::new("(?m)^\s*Prerelease\s*=\s*'[^']*'\r?\n?")
    if ($Check) {
        if ($regex.IsMatch($text)) {
            throw "PowerShell module prerelease in $Path does not match version $Version."
        }
        return
    }
    $updated = $regex.Replace($text, '', 1)
    if ($updated -ne $text) {
        Set-FileText -Path $Path -Text $updated
        Write-Host "Removed PowerShell module prerelease in $Path"
    }
}

function Assert-CargoLockVersions {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Manifests
    )

    $lockPath = Join-Path $repoRoot "Cargo.lock"
    $lockText = [System.IO.File]::ReadAllText($lockPath)
    foreach ($manifest in $Manifests) {
        $manifestText = [System.IO.File]::ReadAllText($manifest)
        $packageBlock = [regex]::Match($manifestText, '(?ms)^\[package\]\r?\n(.*?)(?=^\[|\z)')
        if (-not $packageBlock.Success) {
            throw "Missing [package] section in $manifest."
        }

        $nameMatches = [regex]::Matches($packageBlock.Groups[1].Value, '(?m)^name\s*=\s*"([^"]+)"')
        if ($nameMatches.Count -ne 1) {
            throw "Expected exactly one package name in $manifest; found $($nameMatches.Count)."
        }

        $packageName = $nameMatches[0].Groups[1].Value
        $pattern = '(?m)^\[\[package\]\]\r?\nname = "{0}"\r?\nversion = "([^"]+)"' -f [regex]::Escape($packageName)
        $lockMatches = [regex]::Matches($lockText, $pattern)
        if ($lockMatches.Count -ne 1) {
            throw "Expected exactly one Cargo.lock entry for $packageName; found $($lockMatches.Count)."
        }
        if ($lockMatches[0].Groups[1].Value -ne $Version) {
            throw "Cargo.lock entry for $packageName is $($lockMatches[0].Groups[1].Value), expected $Version."
        }
    }
}

$rootCargoManifest = Join-Path $repoRoot "Cargo.toml"
Update-WorkspaceCargoVersion -Path $rootCargoManifest

$cargoManifests = @($rootCargoManifest)
$cratesRoot = Join-Path $repoRoot "crates"
if (Test-Path -LiteralPath $cratesRoot) {
    $cargoManifests += Get-ChildItem -LiteralPath $cratesRoot -Directory |
        ForEach-Object { Join-Path $_.FullName "Cargo.toml" } |
        Where-Object { Test-Path -LiteralPath $_ }
}

foreach ($manifest in $cargoManifests) {
    Update-CargoPackageVersion -Path $manifest
}

$powerShellModuleManifest = Join-Path $repoRoot "PowerShell\Devolutions.Psign\Devolutions.Psign.psd1"
Update-PowerShellModuleManifestVersion -Path $powerShellModuleManifest

$toolProject = Join-Path $repoRoot "nuget\tool\Devolutions.Psign.Tool.csproj"
Update-RequiredRegex `
    -Path $toolProject `
    -Pattern '(?m)^(\s*<Version Condition="''\$\((?:Version)\)'' == ''''">)([^<]+)(</Version>)' `
    -Description "NuGet tool fallback version" `
    -Replacement {
        param($match)
        "$($match.Groups[1].Value)$Version$($match.Groups[3].Value)"
    }

# Version of every C# package and assembly under dotnet/ (Core, Verification, Signing, Cli, Server, PowerShell module host).
$dotnetBuildProps = Join-Path $repoRoot "dotnet\Directory.Build.props"
Update-RequiredRegex `
    -Path $dotnetBuildProps `
    -Pattern '(?m)^(\s*<Version Condition="''\$\((?:Version)\)'' == ''''">)([^<]+)(</Version>)' `
    -Description "C# (dotnet/) fallback version" `
    -Replacement {
        param($match)
        "$($match.Groups[1].Value)$Version$($match.Groups[3].Value)"
    }

$readmePath = Join-Path $repoRoot "README.md"
Update-RequiredRegex `
    -Path $readmePath `
    -Pattern '(pack-psign-dotnet-tool\.ps1 -Version )\S+' `
    -Description "README pack example version" `
    -Replacement {
        param($match)
        "$($match.Groups[1].Value)$Version"
    }

$releaseWorkflow = Join-Path $repoRoot ".github\workflows\release.yml"
Update-RequiredRegex `
    -Path $releaseWorkflow `
    -Pattern '(description: Release version to build/publish \(for example )\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?(\))' `
    -Description "release workflow example version" `
    -Replacement {
        param($match)
        "$($match.Groups[1].Value)$Version$($match.Groups[3].Value)"
    }

if (-not $SkipCargoLock) {
    if (-not $Check) {
        Push-Location $repoRoot
        try {
            cargo metadata --format-version 1 --quiet | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "cargo metadata failed with exit code $LASTEXITCODE; Cargo.lock may be stale."
            }
        }
        finally {
            Pop-Location
        }
    }
    Assert-CargoLockVersions -Manifests $cargoManifests
    Write-Host "$(if ($Check) { 'Verified' } else { 'Refreshed' }) Cargo.lock"
}

if ($Check) {
    Write-Host "Version $Version is consistent"
}
else {
    Write-Host "Version bumped to $Version"
}
