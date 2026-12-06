using Devolutions.Psign.Core.Catalog;

namespace Devolutions.Psign.Verification;

/// <summary>Catalog <c>.cat</c> trust: CMS digest consistency + PKCS#7 chain (Rust <c>trust_verify_catalog.rs</c>).</summary>
public static class TrustVerifyCatalog
{
    /// <summary>Rust <c>trust_verify_catalog_bytes</c>.</summary>
    public static TrustVerifyPeReport TrustVerifyCatalogBytes(byte[] data, TrustVerifyPeOptions opts)
    {
        var normalized = Core.Cms.Pkcs7Wire.NormalizeForAuthenticode(data);
        CatalogDigest.VerifyDigestConsistency(normalized);
        var (anchors, anchorCerts) = TrustVerifyPe.TrustMaterialFor(opts);
        var digest = CatalogDigest.EContentDigest(normalized);
        var report = TrustVerifyPe.NewReport(anchors);
        TrustVerifyPe.VerifyPkcs7Entry(normalized, 0, digest, Pkcs7DigestBinding.Pkcs9MessageDigest, anchors, anchorCerts, opts, report);
        return report;
    }
}
