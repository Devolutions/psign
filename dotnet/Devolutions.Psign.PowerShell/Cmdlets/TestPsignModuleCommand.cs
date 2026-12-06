using System.Globalization;
using System.Management.Automation;
using System.Security.Cryptography.X509Certificates;
using Devolutions.Psign.PowerShell.Models;
using Devolutions.Psign.PowerShell.Portable;
using Devolutions.Psign.PowerShell.Provider;
using Devolutions.Psign.PowerShell.Trust;
using Devolutions.Psign.PowerShell.Utilities;

namespace Devolutions.Psign.PowerShell.Cmdlets;

/// <summary>
/// Validates whether a PowerShell module's files are correctly signed according
/// to a given execution policy (AllSigned or RemoteSigned). Simulates the checks
/// that PowerShell's engine would perform during Import-Module.
/// </summary>
[Cmdlet(VerbsDiagnostic.Test, "PsignModule", DefaultParameterSetName = PathParameterSet)]
[OutputType(typeof(PsignModuleValidationResult))]
public sealed class TestPsignModuleCommand : PSCmdlet
{
    private const string PathParameterSet = "Path";
    private const string InputObjectParameterSet = "InputObject";

    [Parameter(Mandatory = true, Position = 0, ValueFromPipelineByPropertyName = true, ParameterSetName = PathParameterSet, HelpMessage = "Path to the PowerShell module directory to validate.")]
    [Alias("ModulePath", "PSPath", "InstalledLocation", "ModuleBase")]
    public string Path { get; set; } = string.Empty;

    [Parameter(Mandatory = true, ValueFromPipeline = true, ParameterSetName = InputObjectParameterSet, HelpMessage = "PowerShell module information returned by Get-Module or Get-InstalledModule.")]
    public object InputObject { get; set; } = null!;

    [Parameter(Position = 1)]
    [ValidateSet("AllSigned", "RemoteSigned")]
    public PsignSigningPolicy Policy { get; set; } = PsignSigningPolicy.AllSigned;

    /// <summary>
    /// When set, also verifies that each signer's leaf certificate is in the
    /// TrustedPublisher store (pcert:\CurrentUser\TrustedPublisher or pcert:\LocalMachine\TrustedPublisher).
    /// </summary>
    [Parameter]
    public SwitchParameter RequireTrustedPublisher { get; set; }

    /// <summary>
    /// Also check files found in the module directory that are signable but not
    /// explicitly referenced in the manifest (belt-and-suspenders mode).
    /// </summary>
    [Parameter]
    public SwitchParameter IncludeUnreferenced { get; set; }

    [Parameter]
    public X509Certificate2[] TrustedCertificate { get; set; } = [];

    [Parameter]
    public string[] TrustedCertificatePath { get; set; } = [];

    [Parameter]
    public string? AnchorDirectory { get; set; }

    [Parameter]
    public string? AuthRootCab { get; set; }

    [Parameter]
    public SwitchParameter SkipTrust { get; set; }

    // Extensions that the PowerShell engine's CheckPolicy actually validates
    private static readonly HashSet<string> PolicyCheckedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".ps1xml", ".cdxml",
    };

    // Signable script extensions we enumerate
    private static readonly HashSet<string> SignableScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".psd1", ".ps1xml", ".cdxml",
    };

    protected override void ProcessRecord()
    {
        if (!TryResolveModule(out string moduleDir, out string? manifestPath, out string moduleName))
        {
            return;
        }

        // Parse manifest to discover referenced files
        var fileRoles = new Dictionary<string, ModuleFileRole>(StringComparer.OrdinalIgnoreCase);

        if (manifestPath is not null)
        {
            string relManifest = System.IO.Path.GetRelativePath(moduleDir, manifestPath);
            fileRoles[relManifest] = ModuleFileRole.Manifest;

            try
            {
                var manifest = ModuleManifestInfo.Parse(manifestPath);
                AddRole(fileRoles, moduleDir, manifest.RootModule, manifest);
                AddRoles(fileRoles, manifest.ScriptsToProcess, ModuleFileRole.ScriptsToProcess);
                AddRoles(fileRoles, manifest.NestedModules, ModuleFileRole.NestedModule);
                AddRoles(fileRoles, manifest.TypesToProcess, ModuleFileRole.TypesToProcess);
                AddRoles(fileRoles, manifest.FormatsToProcess, ModuleFileRole.FormatsToProcess);
                AddRoles(fileRoles, manifest.RequiredAssemblies, ModuleFileRole.BinaryModule);
            }
            catch (Exception ex)
            {
                WriteWarning($"Failed to parse manifest: {ex.Message}. Falling back to directory scan.");
            }
        }

        // Optionally include unreferenced signable files
        if (IncludeUnreferenced.IsPresent)
        {
            foreach (string file in Directory.EnumerateFiles(moduleDir, "*", SearchOption.AllDirectories))
            {
                string ext = System.IO.Path.GetExtension(file);
                if (!SignableScriptExtensions.Contains(ext) && !ext.Equals(".dll", StringComparison.OrdinalIgnoreCase))
                    continue;

                string rel = System.IO.Path.GetRelativePath(moduleDir, file);
                if (!fileRoles.ContainsKey(rel))
                {
                    fileRoles[rel] = ModuleFileRole.Unreferenced;
                }
            }
        }

        // Load trusted publisher thumbprints
        var trustedPublishers = LoadTrustedPublishers();
        var disallowedPublishers = LoadDisallowedPublishers();

        // Validate each file
        var results = new List<PsignModuleFileResult>();
        foreach (var (relativePath, role) in fileRoles.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            string fullPath = System.IO.Path.GetFullPath(System.IO.Path.Combine(moduleDir, relativePath));
            if (!IsPathInsideDirectory(moduleDir, fullPath))
            {
                results.Add(new PsignModuleFileResult
                {
                    RelativePath = relativePath,
                    Role = role,
                    RequiredByPolicy = IsRequiredByPolicy(role, relativePath),
                    Status = SignatureStatus.UnknownError,
                    Passes = false,
                    FailureReason = $"Manifest path '{relativePath}' escapes module directory",
                });
                continue;
            }

            if (!File.Exists(fullPath))
            {
                results.Add(new PsignModuleFileResult
                {
                    RelativePath = relativePath,
                    Role = role,
                    RequiredByPolicy = IsRequiredByPolicy(role, relativePath),
                    Status = SignatureStatus.NotSigned,
                    Passes = false,
                    FailureReason = "File not found",
                });
                continue;
            }

            bool requiredByPolicy = IsRequiredByPolicy(role, relativePath);
            var fileResult = ValidateFile(fullPath, relativePath, role, requiredByPolicy, trustedPublishers, disallowedPublishers);
            results.Add(fileResult);
        }

        int failed = results.Count(r => r.RequiredByPolicy && !r.Passes);
        int passed = results.Count(r => r.RequiredByPolicy && r.Passes);
        int skipped = results.Count(r => !r.RequiredByPolicy);
        bool valid = failed == 0;

        string summary = valid
            ? $"Module '{moduleName}' passes {Policy} policy ({passed} files verified)"
            : $"Module '{moduleName}' FAILS {Policy} policy ({failed} file(s) would block loading)";

        WriteObject(new PsignModuleValidationResult
        {
            ModulePath = moduleDir,
            ModuleName = moduleName,
            Policy = Policy,
            RequireTrustedPublisher = RequireTrustedPublisher.IsPresent,
            Valid = valid,
            Summary = summary,
            Files = results.ToArray(),
            FailedCount = failed,
            PassedCount = passed,
            SkippedCount = skipped,
        });
    }

    private bool TryResolveModule(out string moduleDir, out string? manifestPath, out string moduleName)
    {
        moduleDir = string.Empty;
        manifestPath = null;
        moduleName = string.Empty;

        if (ParameterSetName == InputObjectParameterSet)
        {
            return TryResolveInputObject(InputObject, out moduleDir, out manifestPath, out moduleName);
        }

        return TryResolvePath(Path, targetObject: Path, moduleNameOverride: null, out moduleDir, out manifestPath, out moduleName);
    }

    private bool TryResolveInputObject(object inputObject, out string moduleDir, out string? manifestPath, out string moduleName)
    {
        if (inputObject is PSModuleInfo module)
        {
            return TryResolveModuleInfo(module, out moduleDir, out manifestPath, out moduleName);
        }

        if (inputObject is string path)
        {
            return TryResolvePath(path, inputObject, moduleNameOverride: null, out moduleDir, out manifestPath, out moduleName);
        }

        if (inputObject is FileSystemInfo fileSystemInfo)
        {
            return TryResolvePath(fileSystemInfo.FullName, inputObject, moduleNameOverride: null, out moduleDir, out manifestPath, out moduleName);
        }

        var psObject = PSObject.AsPSObject(inputObject);
        string? installedLocation = GetStringProperty(psObject, "InstalledLocation");
        if (!string.IsNullOrWhiteSpace(installedLocation))
        {
            return TryResolvePath(
                installedLocation,
                inputObject,
                moduleNameOverride: GetStringProperty(psObject, "Name"),
                out moduleDir,
                out manifestPath,
                out moduleName);
        }

        string? moduleBase = GetStringProperty(psObject, "ModuleBase");
        if (!string.IsNullOrWhiteSpace(moduleBase))
        {
            return TryResolvePath(
                moduleBase,
                inputObject,
                moduleNameOverride: GetStringProperty(psObject, "Name"),
                out moduleDir,
                out manifestPath,
                out moduleName);
        }

        moduleDir = string.Empty;
        manifestPath = null;
        moduleName = string.Empty;
        WriteError(new ErrorRecord(
            new ArgumentException("Pipeline input must be a module path, PSModuleInfo, or an object with InstalledLocation or ModuleBase."),
            "UnsupportedModuleInputObject", ErrorCategory.InvalidArgument, inputObject));
        return false;
    }

    private bool TryResolvePath(
        string input,
        object targetObject,
        string? moduleNameOverride,
        out string moduleDir,
        out string? manifestPath,
        out string moduleName)
    {
        moduleDir = string.Empty;
        manifestPath = null;
        moduleName = string.Empty;
        string? resolvedPath = null;
        Exception? pathResolutionException = null;

        try
        {
            resolvedPath = SessionState.Path.GetUnresolvedProviderPathFromPSPath(input);
        }
        catch (Exception ex) when (ex is ItemNotFoundException
            or System.Management.Automation.DriveNotFoundException
            or ProviderNotFoundException
            or PSArgumentException
            or NotSupportedException)
        {
            pathResolutionException = ex;
        }

        if (resolvedPath is not null)
        {
            if (Directory.Exists(resolvedPath))
            {
                moduleDir = resolvedPath;
                manifestPath = FindManifest(moduleDir);
                moduleName = moduleNameOverride ?? GetModuleName(moduleDir, manifestPath);
                return true;
            }

            if (File.Exists(resolvedPath) && resolvedPath.EndsWith(".psd1", StringComparison.OrdinalIgnoreCase))
            {
                manifestPath = resolvedPath;
                moduleDir = System.IO.Path.GetDirectoryName(resolvedPath)!;
                moduleName = moduleNameOverride ?? GetModuleName(moduleDir, manifestPath);
                return true;
            }
        }

        string message = pathResolutionException is null
            ? $"Module path not found: {resolvedPath ?? input}"
            : $"Module path not found: {input}. {pathResolutionException.Message}";

        WriteError(new ErrorRecord(
            new DirectoryNotFoundException(message),
            "ModulePathNotFound", ErrorCategory.ObjectNotFound, targetObject));
        return false;
    }

    private bool TryResolveModuleInfo(PSModuleInfo module, out string moduleDir, out string? manifestPath, out string moduleName)
    {
        moduleDir = module.ModuleBase;
        moduleName = module.Name;
        manifestPath = null;

        if (!Directory.Exists(moduleDir))
        {
            WriteError(new ErrorRecord(
                new DirectoryNotFoundException($"Module path not found: {moduleDir}"),
                "ModulePathNotFound", ErrorCategory.ObjectNotFound, module));
            return false;
        }

        manifestPath = module.Path.EndsWith(".psd1", StringComparison.OrdinalIgnoreCase)
            ? module.Path
            : FindManifest(moduleDir);
        return true;
    }

    private static string? GetStringProperty(PSObject psObject, string name)
    {
        object? value = psObject.Properties[name]?.Value;
        return value as string;
    }

    private static string GetModuleName(string moduleDir, string? manifestPath)
    {
        if (manifestPath is not null)
            return System.IO.Path.GetFileNameWithoutExtension(manifestPath);

        string trimmed = moduleDir.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
        return System.IO.Path.GetFileName(trimmed);
    }

    private bool IsRequiredByPolicy(ModuleFileRole role, string relativePath)
    {
        // PowerShell engine behavior:
        // - .psd1 manifest: NEVER checked (explicit skip in GetScriptInfoForFile)
        // - .dll binary modules: NEVER checked by execution policy
        // - Unreferenced: only checked if IncludeUnreferenced + AllSigned
        if (role is ModuleFileRole.Manifest or ModuleFileRole.BinaryModule)
            return false;

        string ext = System.IO.Path.GetExtension(relativePath);

        // Only extensions in PolicyCheckedExtensions are validated by the engine
        if (!PolicyCheckedExtensions.Contains(ext))
            return false;

        // Under RemoteSigned: on Linux all files are "local" and skipped.
        // We treat ALL files as remote for worst-case validation (portable scenario).
        // Under AllSigned: all policy-checked extensions are required.
        return Policy switch
        {
            PsignSigningPolicy.AllSigned => true,
            PsignSigningPolicy.RemoteSigned => true, // worst-case: treat as remote
            _ => false,
        };
    }

    private PsignModuleFileResult ValidateFile(
        string fullPath, string relativePath, ModuleFileRole role,
        bool requiredByPolicy, HashSet<string> trustedPublishers, HashSet<string> disallowedPublishers)
    {
        string ext = System.IO.Path.GetExtension(fullPath);

        // For non-script files that aren't checked, just report their signature status informatively
        if (!SignableScriptExtensions.Contains(ext) && !ext.Equals(".dll", StringComparison.OrdinalIgnoreCase))
        {
            return new PsignModuleFileResult
            {
                RelativePath = relativePath,
                Role = role,
                RequiredByPolicy = false,
                Status = SignatureStatus.NotSupportedFileFormat,
                Passes = true,
            };
        }

        PortableSignature sig;
        try
        {
            sig = PsignPortable.GetSignature(CreateVerifyRequest(fullPath));
        }
        catch (Exception ex)
        {
            return new PsignModuleFileResult
            {
                RelativePath = relativePath,
                Role = role,
                RequiredByPolicy = requiredByPolicy,
                Status = SignatureStatus.UnknownError,
                Passes = false,
                FailureReason = $"Verification error: {ex.Message}",
            };
        }

        // Determine effective status — prefer TrustStatus when available
        SignatureStatus effectiveStatus = sig.TrustStatus ?? sig.Status;
        bool signatureValid = effectiveStatus == SignatureStatus.Valid;

        // Publisher trust check — compute thumbprint directly from DER bytes so Disallowed / TrustedPublisher
        // checks remain reliable even on platforms where X509Certificate2 cannot load ML-DSA certificates.
        string? signerThumbprint = null;
        string? signerSubject = null;
        if (!string.IsNullOrWhiteSpace(sig.SignerCertificateDerBase64))
        {
            try
            {
                byte[] signerDer = Convert.FromBase64String(sig.SignerCertificateDerBase64);
                signerThumbprint = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(signerDer));
                signerSubject = Devolutions.Psign.Core.X509.CertificateInfo.TryParse(signerDer)?.SubjectName;
            }
            catch (FormatException)
            {
            }
        }

        signerThumbprint ??= sig.SignerCertificate?.Thumbprint;
        signerSubject ??= sig.SignerCertificate?.Subject;
        bool isTrustedPublisher = signerThumbprint is not null
            && trustedPublishers.Contains(signerThumbprint);
        bool isDisallowedPublisher = signerThumbprint is not null
            && disallowedPublishers.Contains(signerThumbprint);

        bool passes;
        string? failureReason = null;

        if (!requiredByPolicy)
        {
            // Not required by policy — always passes (informational only)
            passes = true;
        }
        else if (!signatureValid)
        {
            passes = false;
            failureReason = effectiveStatus switch
            {
                SignatureStatus.NotSigned => "File is not signed",
                SignatureStatus.HashMismatch => "Signature hash does not match file content",
                SignatureStatus.NotTrusted => "Signing certificate is explicitly distrusted",
                SignatureStatus.Incompatible => "Unsupported signature algorithm",
                _ => $"Signature validation failed: {effectiveStatus}",
            };
        }
        else if (isDisallowedPublisher)
        {
            passes = false;
            failureReason = signerThumbprint is not null
                ? $"Signer {signerSubject} ({signerThumbprint}) is in Disallowed store"
                : "No signer certificate found";
        }
        else if (RequireTrustedPublisher.IsPresent && !isTrustedPublisher)
        {
            passes = false;
            failureReason = signerThumbprint is not null
                ? $"Signer {signerSubject} ({signerThumbprint}) not in TrustedPublisher store"
                : "No signer certificate found";
        }
        else
        {
            passes = true;
        }

        return new PsignModuleFileResult
        {
            RelativePath = relativePath,
            Role = role,
            RequiredByPolicy = requiredByPolicy,
            Status = sig.Status,
            TrustStatus = sig.TrustStatus,
            SignerSubject = signerSubject,
            SignerThumbprint = signerThumbprint,
            IsTrustedPublisher = isTrustedPublisher,
            IsDisallowedPublisher = isDisallowedPublisher,
            Passes = passes,
            FailureReason = failureReason,
        };
    }

    private PortableGetSignatureRequest CreateVerifyRequest(string path)
    {
        string? resolvedAuthRootCab = AuthRootCab is null
            ? null
            : SessionState.Path.GetUnresolvedProviderPathFromPSPath(AuthRootCab);

        if (!SkipTrust.IsPresent
            && resolvedAuthRootCab is null
            && AnchorDirectory is null
            && TrustedCertificatePath.Length == 0
            && TrustedCertificate.Length == 0)
        {
            resolvedAuthRootCab = AuthRootCache.GetOrDownloadAuthRootCab(
                msg => WriteVerbose(msg));
        }

        return new PortableGetSignatureRequest
        {
            Path = path,
            TrustedCertificatePaths = TrustedCertificatePath
                .Select(p => SessionState.Path.GetUnresolvedProviderPathFromPSPath(p))
                .ToArray(),
            TrustedCertificatesDerBase64 = TrustedCertificate
                .Select(c => Convert.ToBase64String(c.Export(X509ContentType.Cert)))
                .ToArray(),
            AnchorDirectory = AnchorDirectory is null
                ? null
                : SessionState.Path.GetUnresolvedProviderPathFromPSPath(AnchorDirectory),
            AuthRootCab = resolvedAuthRootCab,
            PreferTimestampSigningTime = true,
            RequireValidTimestamp = false,
            OnlineAia = true,
            OnlineOcsp = false,
            RevocationMode = "Off",
        };
    }

    private HashSet<string> LoadTrustedPublishers()
    {
        if (!RequireTrustedPublisher.IsPresent)
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Match Windows PowerShell publisher trust: Cert:\CurrentUser\TrustedPublisher
        // and Cert:\LocalMachine\TrustedPublisher contain the trusted leaf signing certs.
        return LoadStoreThumbprints("TrustedPublisher");
    }

    private static HashSet<string> LoadDisallowedPublishers()
    {
        // Match PowerShell's "Never run" behavior: the leaf signer is added to
        // Cert:\CurrentUser\Disallowed and subsequent policy checks are blocked.
        return LoadStoreThumbprints("Disallowed");
    }

    private static HashSet<string> LoadStoreThumbprints(string storeName)
    {
        var thumbprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string baseDir = CertStorePathHelper.ResolveBaseDirectory();
        foreach (string scope in new[] { "CurrentUser", "LocalMachine" })
        {
            string storePath = System.IO.Path.Combine(baseDir, scope, storeName);
            if (!Directory.Exists(storePath))
                continue;

            foreach (string certFile in Directory.EnumerateFiles(storePath, "*.der"))
            {
                string thumbprint = System.IO.Path.GetFileNameWithoutExtension(certFile);
                thumbprints.Add(thumbprint);
            }
        }

        return thumbprints;
    }

    private static bool IsPathInsideDirectory(string baseDir, string candidateFullPath)
    {
        StringComparison comparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        string resolvedBase = ResolveFinalPath(baseDir)
            .TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar)
            + System.IO.Path.DirectorySeparatorChar;
        string resolvedCandidate = ResolveFinalPath(candidateFullPath);
        return resolvedCandidate.StartsWith(resolvedBase, comparison);
    }

    private static string ResolveFinalPath(string path)
    {
        string full = System.IO.Path.GetFullPath(path);
        var stack = new Stack<string>();
        string? current = full;
        while (!string.IsNullOrEmpty(current))
        {
            try
            {
                if (File.Exists(current))
                {
                    var target = File.ResolveLinkTarget(current, returnFinalTarget: true);
                    current = target is not null ? System.IO.Path.GetFullPath(target.FullName) : current;
                    break;
                }

                if (Directory.Exists(current))
                {
                    var target = Directory.ResolveLinkTarget(current, returnFinalTarget: true);
                    current = target is not null ? System.IO.Path.GetFullPath(target.FullName) : current;
                    break;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                break;
            }

            string? parent = System.IO.Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.Ordinal))
            {
                break;
            }

            stack.Push(System.IO.Path.GetFileName(current));
            current = parent;
        }

        string result = current ?? full;
        while (stack.Count > 0)
        {
            result = System.IO.Path.Combine(result, stack.Pop());
        }

        return System.IO.Path.GetFullPath(result);
    }

    private static string? FindManifest(string moduleDir)
    {
        string trimmed = moduleDir.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
        string dirName = System.IO.Path.GetFileName(trimmed);
        if (!string.IsNullOrEmpty(dirName))
        {
            string candidate = System.IO.Path.Combine(moduleDir, dirName + ".psd1");
            if (File.Exists(candidate))
                return candidate;
        }

        // Fallback: any .psd1 in the root
        string[] manifests = Directory.GetFiles(moduleDir, "*.psd1", SearchOption.TopDirectoryOnly);
        return manifests.Length > 0 ? manifests[0] : null;
    }

    private static void AddRole(
        Dictionary<string, ModuleFileRole> roles, string moduleDir,
        string? rootModule, ModuleManifestInfo manifest)
    {
        if (string.IsNullOrWhiteSpace(rootModule))
            return;

        string ext = System.IO.Path.GetExtension(rootModule);
        ModuleFileRole role = ext.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            ? ModuleFileRole.BinaryModule
            : ModuleFileRole.RootModule;

        roles.TryAdd(rootModule, role);
    }

    private static void AddRoles(
        Dictionary<string, ModuleFileRole> roles, string[] paths, ModuleFileRole role)
    {
        foreach (string p in paths)
        {
            if (!string.IsNullOrWhiteSpace(p))
            {
                // For nested modules that are DLLs, mark as BinaryModule
                string ext = System.IO.Path.GetExtension(p);
                ModuleFileRole effectiveRole = ext.Equals(".dll", StringComparison.OrdinalIgnoreCase)
                    ? ModuleFileRole.BinaryModule
                    : role;
                roles.TryAdd(p, effectiveRole);
            }
        }
    }
}
