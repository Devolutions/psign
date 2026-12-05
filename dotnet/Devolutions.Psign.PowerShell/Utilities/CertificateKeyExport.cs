using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.Psign.Core;
using Devolutions.Psign.Signing.Keys;

namespace Devolutions.Psign.PowerShell.Utilities;

/// <summary>Private key export from <see cref="X509Certificate2"/> objects for the portable signer.</summary>
internal static class CertificateKeyExport
{
    // id-ml-dsa-44 / 65 / 87 (FIPS 204, RFC 9881).
    private static readonly HashSet<string> MlDsaOids =
    [
        "2.16.840.1.101.3.4.3.17",
        "2.16.840.1.101.3.4.3.18",
        "2.16.840.1.101.3.4.3.19",
    ];

    internal static bool IsMlDsa(X509Certificate2 certificate) =>
        certificate.PublicKey.Oid.Value is { } oid && MlDsaOids.Contains(oid);

    /// <summary>
    /// Export the ML-DSA private key of <paramref name="certificate"/> as PKCS#8 DER. .NET 8 has no ML-DSA key type,
    /// so the key leaves through a PKCS#12 export under a one-time password (the OS or a newer runtime encodes it) and
    /// is read back with the portable PKCS#12 reader.
    /// </summary>
    /// <exception cref="CryptographicException">The key is missing or not exportable.</exception>
    /// <exception cref="PsignException">The exported PKCS#12 has no key matching the certificate.</exception>
    internal static byte[] ExportMlDsaPkcs8(X509Certificate2 certificate)
    {
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        byte[] pfx = certificate.Export(X509ContentType.Pkcs12, password);
        try
        {
            PrivateKeyMaterial key = Pkcs12Identity.Parse(pfx, password).PrivateKey;
            Pkcs12Identity.EnsureKeyMatchesCertificate(certificate.RawData, key);
            return key.Pkcs8Der.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }

    /// <summary>
    /// Read the signer certificate of a PKCS#12 file with the same reader the portable signer uses, so validation
    /// works for key algorithms the .NET runtime cannot import (ML-DSA before .NET 10). The returned certificate has no
    /// private key; the reader has already checked that the archive holds a matching one.
    /// </summary>
    internal static X509Certificate2 LoadPfxSignerCertificate(string path, string? password)
    {
        ParsedPfxIdentity identity = Pkcs12Identity.Parse(File.ReadAllBytes(path), password ?? string.Empty);
        return new X509Certificate2(identity.SignerCertificateDer);
    }
}
