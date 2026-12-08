using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Verification.Picky;

namespace Devolutions.Psign.Verification;

/// <summary>Issuer walk over PKCS#7-embedded + anchor pools (Rust <c>chain.rs</c>).</summary>
public static class TrustChain
{
    private static bool SubjectEquals(CertificateInfo c, byte[] name) => c.Subject.AsSpan().SequenceEqual(name);

    private static PsignException Unresolved(byte[] issuerDn) =>
        new($"could not resolve issuer certificate for subject {PickyFormat.NameDebug(issuerDn)}");

    private static CertificateInfo? SelectIssuerCandidate(CertificateInfo current, IReadOnlyList<CertificateInfo> pool)
    {
        byte[] issuerDn = current.Issuer;
        string currentThumb = Anchors.CertSha1ThumbprintHex(current);
        var candidates = pool
            .Where(c => SubjectEquals(c, issuerDn) && Anchors.CertSha1ThumbprintHex(c) != currentThumb)
            .ToList();
        if (candidates.Count <= 1)
        {
            return candidates.Count == 1 ? candidates[0] : null;
        }

        // Prefer a candidate whose SubjectKeyIdentifier matches current's AuthorityKeyIdentifier.
        var akiMatched = candidates.Where(c =>
        {
            try
            {
                PickyCert.IsParentOf(c, current);
                return true;
            }
            catch (PickyException)
            {
                return false;
            }
        }).ToList();
        var shortlist = akiMatched.Count > 0 ? akiMatched : candidates;
        if (shortlist.Count == 1)
        {
            return shortlist[0];
        }

        // Disambiguate same-DN CAs (e.g., RSA + ML-DSA CA rotation) by verifying the signature.
        foreach (var candidate in shortlist)
        {
            try
            {
                VerifyCertSignature(current, candidate);
                return candidate;
            }
            catch (PsignException)
            {
            }
        }

        return shortlist[0];
    }

    /// <summary>
    /// Follow <c>leaf.issuer</c> through <paramref name="pool"/> until a self-signed certificate is reached. Returns the
    /// certificates from the leaf's immediate issuer toward the terminal root. When <paramref name="anchors"/> is given and
    /// a chain certificate's SHA-1 thumbprint is trusted, the walk stops there ("trust at boundary").
    /// </summary>
    public static List<CertificateInfo> IssuerChainExcludingLeaf(CertificateInfo leaf, IReadOnlyList<CertificateInfo> pool, AnchorStore? anchors)
    {
        var output = new List<CertificateInfo>();
        if (PickyCert.IsSelfIssued(leaf))
        {
            return output;
        }

        var visited = new HashSet<string>(StringComparer.Ordinal) { Anchors.CertSha1ThumbprintHex(leaf) };
        var current = leaf;
        int steps = 0;
        while (true)
        {
            byte[] issuerDn = current.Issuer;
            var parent = SelectIssuerCandidate(current, pool);
            if (parent is null)
            {
                if (anchors is not null && output.Count > 0 && anchors.Contains(output[^1]))
                {
                    break;
                }

                throw Unresolved(issuerDn);
            }

            if (!visited.Add(Anchors.CertSha1ThumbprintHex(parent)))
            {
                throw new PsignException("certificate chain too long (possible loop)");
            }

            output.Add(parent);
            steps++;
            if (steps > 32)
            {
                throw new PsignException("certificate chain too long (possible loop)");
            }

            if (PickyCert.IsSelfIssued(parent))
            {
                break;
            }

            if (anchors is not null && anchors.Contains(parent))
            {
                break;
            }

            current = parent;
        }

        return output;
    }

    /// <summary>
    /// Like <see cref="IssuerChainExcludingLeaf"/>, fetching missing issuers through AIA when <paramref name="online"/>
    /// enables it. Fetched certificates are appended to <paramref name="pool"/>.
    /// </summary>
    public static List<CertificateInfo> IssuerChainExcludingLeafOnline(CertificateInfo leaf, List<CertificateInfo> pool, OnlineTrustOptions online, AnchorStore? anchors)
    {
        var output = new List<CertificateInfo>();
        if (PickyCert.IsSelfIssued(leaf))
        {
            return output;
        }

        var visited = new HashSet<string>(StringComparer.Ordinal) { Anchors.CertSha1ThumbprintHex(leaf) };
        var poolThumbs = new HashSet<string>(pool.Select(Anchors.CertSha1ThumbprintHex), StringComparer.Ordinal);
        var current = leaf;
        int steps = 0;
        while (true)
        {
            byte[] issuerDn = current.Issuer;
            var parent = SelectIssuerCandidate(current, pool);
            if (parent is not null)
            {
                if (!visited.Add(Anchors.CertSha1ThumbprintHex(parent)))
                {
                    throw new PsignException("certificate chain too long (possible loop)");
                }

                steps++;
                if (steps > 32)
                {
                    throw new PsignException("certificate chain too long (possible loop)");
                }

                bool done = PickyCert.IsSelfIssued(parent);
                output.Add(parent);
                if (anchors is not null && anchors.Contains(parent))
                {
                    break;
                }

                if (done)
                {
                    break;
                }

                current = parent;
                continue;
            }

            var fetched = OnlineTrust.IssuerCandidatesFromAia(current, online);
            bool addedMatching = false;
            foreach (var cert in fetched)
            {
                if (poolThumbs.Add(Anchors.CertSha1ThumbprintHex(cert)))
                {
                    if (SubjectEquals(cert, issuerDn))
                    {
                        addedMatching = true;
                    }

                    pool.Add(cert);
                }
            }

            if (!addedMatching)
            {
                if (anchors is not null && output.Count > 0 && anchors.Contains(output[^1]))
                {
                    break;
                }

                throw Unresolved(issuerDn);
            }
        }

        return output;
    }

    /// <summary>
    /// Build <paramref name="leaf"/>'s chain from <paramref name="pool"/> plus the anchor certificates (AIA when enabled),
    /// require it to end in <paramref name="anchors"/>, apply the revocation policy, and verify every certificate signature
    /// and validity period at <paramref name="instant"/>. Returns the terminal root.
    /// </summary>
    public static CertificateInfo VerifyCertificateChainToAnchors(
        CertificateInfo leaf,
        IEnumerable<CertificateInfo> pool,
        AnchorStore anchors,
        IReadOnlyList<CertificateInfo> anchorCerts,
        OnlineTrustOptions online,
        DateTimeOffset instant,
        bool verboseChain,
        TextWriter? log = null)
    {
        var merged = MergeUniqueCerts(anchorCerts, pool);
        var chain = IssuerChainExcludingLeafOnline(leaf, merged, online, anchors);
        var root = TerminalRootCert(leaf, chain);
        var rootThumb = Anchors.CertSha1Thumbprint(root);
        if (verboseChain)
        {
            log ??= Console.Error;
            log.WriteLine($"trust-verify: leaf subject: {PickyCert.SubjectDisplay(leaf)}");
            for (int i = 0; i < chain.Count; i++)
            {
                log.WriteLine($"trust-verify:   chain[{i}] subject: {PickyCert.SubjectDisplay(chain[i])}");
            }
        }

        if (!anchors.ContainsThumbprint(rootThumb))
        {
            throw new PsignException(
                $"terminal root certificate is not in the anchor store (SHA-1 thumbprint {rootThumb[0]:x2}{rootThumb[1]:x2}…)");
        }

        OnlineTrust.CheckRevocationChain(leaf, chain, online);
        if (PickyCert.IsSelfIssued(leaf) && chain.Count == 0)
        {
            try
            {
                VerifySelfIssuedAnchorAt(leaf, instant);
            }
            catch (PsignException e)
            {
                throw new PsignException($"certificate chain verification: {e.Message}");
            }

            return root;
        }

        try
        {
            VerifyCertChainAt(leaf, chain, instant);
        }
        catch (PsignException e)
        {
            throw new PsignException($"certificate chain verification: {e.Message}");
        }

        return root;
    }

    /// <summary>
    /// Whether <paramref name="cert"/> is signed with pure or composite ML-DSA (its <c>signatureAlgorithm</c> is an
    /// <c>id-ml-dsa-*</c> or RFC 10073 <c>id-MLDSA*-*</c> OID), which psign verifies itself instead of the picky port.
    /// </summary>
    public static bool CertIsMlDsaSigned(CertificateInfo cert) => CompositeMlDsa.IsPqSignatureOid(cert.SignatureAlgorithm.Oid);

    /// <summary>
    /// Verify <paramref name="leaf"/> against its issuer <paramref name="chain"/> (leaf's issuer first, root last) at
    /// <paramref name="instant"/>: validity periods, issuer <c>cA</c> basic constraints / path length, issuer name and
    /// key-identifier linkage, and every certificate signature (Rust <c>chain::verify_cert_chain_at</c>).
    /// </summary>
    /// <remarks>
    /// Equivalent to picky's <c>leaf.verifier().chain(chain).exact_date(instant).verify()</c> (<see cref="PickyCert.VerifyExact"/>),
    /// which is used unchanged when no certificate is ML-DSA-signed; ML-DSA-44/65/87 certificate signatures (RFC 9881) are
    /// verified through <see cref="MlDsaX509"/> since picky has no ML-DSA verifier. Throws <see cref="PsignException"/>
    /// with the Rust error text.
    /// </remarks>
    public static void VerifyCertChainAt(CertificateInfo leaf, IReadOnlyList<CertificateInfo> chain, DateTimeOffset instant)
    {
        if (!CertIsMlDsaSigned(leaf) && !chain.Any(CertIsMlDsaSigned))
        {
            PickyCert.VerifyExact(leaf, chain, instant);
            return;
        }

        var now = PickyFormat.Truncate(instant);
        CheckCertValidityAt(leaf, now);
        if (chain.Count == 0)
        {
            if (PickyCert.IsSelfIssued(leaf))
            {
                VerifyCertSignature(leaf, leaf);
                return;
            }

            throw new PsignException($"certificate chain is empty for non-self-issued certificate {PickyCert.SubjectDisplay(leaf)}");
        }

        var current = leaf;
        // RFC 5280 §6.1.4(l): only non-self-issued intermediate CAs count toward pathLenConstraint.
        int nonSelfIssuedIntermediates = 0;
        for (int depth = 0; depth < chain.Count; depth++)
        {
            var parent = chain[depth];
            var (_, ca, pathLen) = PickyCert.BasicConstraints(parent);
            if (ca != true)
            {
                throw new PsignException($"issuer {PickyCert.SubjectDisplay(parent)} is not a CA (basicConstraints cA not asserted)");
            }

            if (pathLen is { } pl && pl < nonSelfIssuedIntermediates)
            {
                throw new PsignException($"certificate chain exceeds path length constraint {pl} of {PickyCert.SubjectDisplay(parent)}");
            }

            CheckCaKeyCertSign(parent);
            CheckCertValidityAt(parent, now);
            PickyCert.IsParentOf(parent, current);
            VerifyCertSignature(current, parent);
            if (!PickyCert.IsSelfIssued(parent))
            {
                nonSelfIssuedIntermediates++;
            }

            current = parent;
        }
    }

    private static void CheckCaKeyCertSign(CertificateInfo parent)
    {
        foreach (var ext in parent.Extensions.Where(e => e.Oid == Oids.KeyUsage))
        {
            byte[] bits;
            int unusedBits;
            try
            {
                var r = new System.Formats.Asn1.AsnReader(ext.Value, System.Formats.Asn1.AsnEncodingRules.DER);
                bits = r.ReadBitString(out unusedBits);
                r.ThrowIfNotEmpty();
            }
            catch (System.Formats.Asn1.AsnContentException e)
            {
                throw new PsignException($"CA {PickyCert.SubjectDisplay(parent)} keyUsage extension: {e.Message}");
            }

            // RFC 5280 §4.2.1.3: keyCertSign is bit 5 (MSB-first => 0x04 in byte 0).
            bool hasKeyCertSign = bits.Length > 0 && (bits.Length * 8 - unusedBits) > 5 && (bits[0] & 0x04) != 0;
            if (!hasKeyCertSign)
            {
                throw new PsignException($"issuer {PickyCert.SubjectDisplay(parent)} keyUsage does not assert keyCertSign");
            }
        }
    }

    /// <summary>
    /// Verify a self-issued certificate that is itself the trust anchor: its validity period at <paramref name="instant"/>
    /// and its self-signature (ML-DSA through <see cref="MlDsaX509"/>, other algorithms through the picky port); Rust
    /// <c>chain::verify_self_issued_anchor_at</c>. Throws <see cref="PsignException"/> with the Rust error text.
    /// </summary>
    public static void VerifySelfIssuedAnchorAt(CertificateInfo cert, DateTimeOffset instant)
    {
        CheckCertValidityAt(cert, PickyFormat.Truncate(instant));
        VerifyCertSignature(cert, cert);
    }

    private static void CheckCertValidityAt(CertificateInfo cert, DateTimeOffset now)
    {
        var notBefore = PickyFormat.Truncate(cert.NotBefore);
        var notAfter = PickyFormat.Truncate(cert.NotAfter);
        if (notBefore > now)
        {
            throw new PsignException(
                $"certificate {PickyCert.SubjectDisplay(cert)} is not yet valid (notBefore {PickyFormat.Date(notBefore)}, verification time {PickyFormat.Date(now)})");
        }

        if (notAfter < now)
        {
            throw new PsignException(
                $"certificate {PickyCert.SubjectDisplay(cert)} expired (notAfter {PickyFormat.Date(notAfter)}, verification time {PickyFormat.Date(now)})");
        }
    }

    /// <summary>
    /// Verify <paramref name="cert"/>'s signature with <paramref name="issuer"/>'s public key (pure ML-DSA through
    /// <see cref="MlDsaX509"/>, composite ML-DSA through <see cref="CompositeMlDsa"/>, other algorithms through the picky
    /// port); Rust <c>chain::verify_cert_signature</c>.
    /// </summary>
    public static void VerifyCertSignature(CertificateInfo cert, CertificateInfo issuer)
    {
        string subject = PickyCert.SubjectDisplay(cert);
        if (!cert.SignatureAlgorithm.Equals(cert.TbsSignatureAlgorithm))
        {
            throw new PsignException($"certificate {subject} signatureAlgorithm does not match tbsCertificate.signature");
        }

        if (CompositeMlDsa.IsPqSignatureOid(cert.SignatureAlgorithm.Oid))
        {
            try
            {
                CompositeMlDsa.VerifyPqWithSpki(issuer.SubjectPublicKeyInfo, cert.SignatureAlgorithm, cert.TbsCertificate, cert.Signature);
            }
            catch (PsignException e)
            {
                throw new PsignException($"certificate {subject} signature: {e.Message}");
            }

            return;
        }

        if (!PickySignature.IsSupported(cert.SignatureAlgorithm.Oid))
        {
            throw new PsignException($"certificate {subject} signature algorithm: unsupported algorithm: {cert.SignatureAlgorithm.Oid}");
        }

        var err = PickySignature.Verify(cert.SignatureAlgorithm.Oid, issuer.SubjectPublicKeyInfo, cert.TbsCertificate, cert.Signature);
        if (err is not null)
        {
            throw new PsignException($"certificate {subject} signature: {err}");
        }
    }

    /// <summary>The leaf when self-issued, otherwise the last chain certificate.</summary>
    public static CertificateInfo TerminalRootCert(CertificateInfo leaf, IReadOnlyList<CertificateInfo> chain)
    {
        if (PickyCert.IsSelfIssued(leaf))
        {
            return leaf;
        }

        if (chain.Count == 0)
        {
            throw new InvalidOperationException("non-empty issuer chain");
        }

        return chain[^1];
    }

    /// <summary>Merge certificate bags and drop duplicates by SHA-1 thumbprint.</summary>
    public static List<CertificateInfo> MergeUniqueCerts(IEnumerable<CertificateInfo> primary, IEnumerable<CertificateInfo> extra)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var output = new List<CertificateInfo>();
        foreach (var c in primary.Concat(extra))
        {
            if (seen.Add(Anchors.CertSha1ThumbprintHex(c)))
            {
                output.Add(c);
            }
        }

        return output;
    }
}
