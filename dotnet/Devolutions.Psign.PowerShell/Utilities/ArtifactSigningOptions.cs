using System.Management.Automation;
using Devolutions.Psign.PowerShell.Models;

namespace Devolutions.Psign.PowerShell.Utilities;

internal static class ArtifactSigningOptions
{
    /// <summary>
    /// Build the portable-core Artifact Signing options; <c>null</c> when validation is not requested.
    /// Any publisher ID, private trust root, or missing-timestamp opt-in implies validation.
    /// </summary>
    internal static PortableArtifactSigningOptions? Create(
        PSCmdlet cmdlet,
        bool requested,
        string[] publisherIds,
        string[] privateTrustRootPaths,
        bool allowMissingTimestamp)
    {
        if (!requested && publisherIds.Length == 0 && privateTrustRootPaths.Length == 0 && !allowMissingTimestamp)
        {
            return null;
        }

        string[] trimmedIds = publisherIds.Select(id => id.Trim()).ToArray();
        if (trimmedIds.Any(string.IsNullOrEmpty))
        {
            throw new PSArgumentException("Artifact Signing publisher ID must not be empty.", nameof(publisherIds));
        }

        return new PortableArtifactSigningOptions
        {
            PublisherIds = trimmedIds,
            PrivateTrustRootPaths = privateTrustRootPaths
                .Select(p => cmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath(p))
                .ToArray(),
            AllowMissingTimestamp = allowMissingTimestamp,
        };
    }
}
