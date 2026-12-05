Set-StrictMode -Version Latest

<#
    .SYNOPSIS
    ML-DSA-44/65/87 signing through Set-PsignSignature and Protect-PsignModule with the committed test PKI
    (tests/fixtures/ml-dsa-authenticode). -PfxPath runs everywhere; -Certificate needs a runtime whose
    X509Certificate2 can load and export an ML-DSA key (.NET 10, or Windows with ML-DSA in CNG).
#>

BeforeDiscovery {
    $script:MlDsaSets = @(
        @{ Set = 'ml-dsa-44'; Hash = 'Sha256' }
        @{ Set = 'ml-dsa-65'; Hash = 'Sha384' }
        @{ Set = 'ml-dsa-87'; Hash = 'Sha512' }
    )

    $fixturePki = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'tests/fixtures/ml-dsa-authenticode/pki'
    $script:SkipCertificateObject = $true
    try {
        $probe = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            (Join-Path $fixturePki 'ml-dsa-44-code-signing.pfx'),
            'MlDsaCodeSign123!',
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
        if ($probe.HasPrivateKey) {
            $null = $probe.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, 'probe')
            $script:SkipCertificateObject = $false
        }
    }
    catch {
    }

    # Only Windows key storage honours a non-exportable PKCS#12 import; Unix runtimes always allow export.
    $script:SkipNotExportable = $script:SkipCertificateObject -or -not $IsWindows
}

BeforeAll {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    Import-Module (Join-Path $repoRoot 'PowerShell/Devolutions.Psign/Devolutions.Psign.psd1') -Force
    $env:PSIGN_NO_AUTO_TRUST = '1'

    $script:Pki = Join-Path $repoRoot 'tests/fixtures/ml-dsa-authenticode/pki'
    $script:PfxPasswordText = 'MlDsaCodeSign123!'
    $script:PfxPassword = ConvertTo-SecureString $script:PfxPasswordText -AsPlainText -Force
    $script:TestDir = Join-Path ([System.IO.Path]::GetTempPath()) "psign-mldsa-$([System.Guid]::NewGuid().ToString('N').Substring(0,8))"
    New-Item -ItemType Directory -Path $script:TestDir -Force | Out-Null

    function script:New-UnsignedScript([string] $Name) {
        $path = Join-Path $script:TestDir $Name
        Set-Content -LiteralPath $path -Value "Write-Output 'ml-dsa $Name'" -Encoding utf8
        $path
    }

    function script:Get-MlDsaCertificate([string] $Set, [switch] $NotExportable) {
        $flags = if ($NotExportable) {
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
        }
        else {
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        }
        [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            (Join-Path $script:Pki "$Set-code-signing.pfx"), $script:PfxPasswordText, $flags)
    }
}

AfterAll {
    if (Test-Path $script:TestDir) {
        Remove-Item -Recurse -Force $script:TestDir
    }
    Remove-Item Env:\PSIGN_NO_AUTO_TRUST -ErrorAction SilentlyContinue
}

Describe 'Set-PsignSignature with ML-DSA' {
    It 'signs with -PfxPath (<Set>)' -TestCases $script:MlDsaSets {
        param($Set, $Hash)
        $path = New-UnsignedScript "pfx-$Set.ps1"

        Set-PsignSignature -FilePath $path -PfxPath (Join-Path $script:Pki "$Set-code-signing.pfx") `
            -Password $script:PfxPassword -HashAlgorithm $Hash -Force | Out-Null

        $sig = Get-PsignSignature -FilePath $path -TrustedCertificatePath (Join-Path $script:Pki "$Set-root-ca.crt")
        $sig.Status | Should -Be 'Valid'
    }

    It 'signs with -CertificatePath and -PrivateKeyPath (<Set>)' -TestCases $script:MlDsaSets {
        param($Set, $Hash)
        $path = New-UnsignedScript "files-$Set.ps1"

        Set-PsignSignature -FilePath $path -CertificatePath (Join-Path $script:Pki "$Set-code-signing.crt") `
            -PrivateKeyPath (Join-Path $script:Pki "$Set-code-signing.key") -HashAlgorithm $Hash -Force | Out-Null

        $sig = Get-PsignSignature -FilePath $path -TrustedCertificatePath (Join-Path $script:Pki "$Set-root-ca.crt")
        $sig.Status | Should -Be 'Valid'
    }

    It 'signs with a portable cert-store -Thumbprint (<Set>)' -TestCases $script:MlDsaSets {
        param($Set, $Hash)
        $path = New-UnsignedScript "store-$Set.ps1"
        $storeRoot = Join-Path $script:TestDir "store-$Set"
        $storeDir = Join-Path $storeRoot 'CurrentUser/MY'
        New-Item -ItemType Directory -Path $storeDir -Force | Out-Null
        $leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            (Join-Path $script:Pki "$Set-code-signing.crt"))
        [System.IO.File]::WriteAllBytes((Join-Path $storeDir "$($leaf.Thumbprint).der"), $leaf.RawData)
        Copy-Item (Join-Path $script:Pki "$Set-code-signing.key") (Join-Path $storeDir "$($leaf.Thumbprint).key")

        Set-PsignSignature -FilePath $path -Thumbprint $leaf.Thumbprint -CertStoreDirectory $storeRoot `
            -HashAlgorithm $Hash -Force | Out-Null

        $sig = Get-PsignSignature -FilePath $path -TrustedCertificatePath (Join-Path $script:Pki "$Set-root-ca.crt")
        $sig.Status | Should -Be 'Valid'
    }

    It 'signs with an ML-DSA -Certificate object (<Set>)' -TestCases $script:MlDsaSets -Skip:$script:SkipCertificateObject {
        param($Set, $Hash)
        $path = New-UnsignedScript "cert-$Set.ps1"
        $cert = Get-MlDsaCertificate $Set

        Set-PsignSignature -FilePath $path -Certificate $cert -HashAlgorithm $Hash -Force | Out-Null

        $sig = Get-PsignSignature -FilePath $path -TrustedCertificatePath (Join-Path $script:Pki "$Set-root-ca.crt")
        $sig.Status | Should -Be 'Valid'
    }

    It 'reports a clear error for a non-exportable ML-DSA key' -Skip:$script:SkipNotExportable {
        $path = New-UnsignedScript 'not-exportable.ps1'
        $cert = Get-MlDsaCertificate 'ml-dsa-44' -NotExportable

        { Set-PsignSignature -FilePath $path -Certificate $cert -Force -ErrorAction Stop } |
            Should -Throw '*exportable ML-DSA private key*'
    }
}

Describe 'Protect-PsignModule with ML-DSA' {
    It 'signs a module with an ML-DSA -Certificate object' -Skip:$script:SkipCertificateObject {
        $moduleDir = Join-Path $script:TestDir 'MlDsaModule'
        New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null
        "@{ RootModule = 'MlDsaModule.psm1'; ModuleVersion = '1.0.0'; GUID = '5d0f0f6e-7a51-4c8e-9a52-6d1c2b7f3a10' }" |
            Set-Content (Join-Path $moduleDir 'MlDsaModule.psd1')
        'function Get-MlDsaModule { }' | Set-Content (Join-Path $moduleDir 'MlDsaModule.psm1')

        $result = Protect-PsignModule -Path $moduleDir -Certificate (Get-MlDsaCertificate 'ml-dsa-65') -HashAlgorithm Sha384
        $result.Failed | Should -Be 0
        $result.Succeeded | Should -Be 2

        $root = Join-Path $script:Pki 'ml-dsa-65-root-ca.crt'
        foreach ($file in 'MlDsaModule.psd1', 'MlDsaModule.psm1') {
            (Get-PsignSignature -FilePath (Join-Path $moduleDir $file) -TrustedCertificatePath $root).Status |
                Should -Be 'Valid'
        }
    }
}
