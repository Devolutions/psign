using Devolutions.Psign.Core.Asn1;
using Devolutions.Psign.Core.Cms;

namespace Devolutions.Psign.Core.Authenticode;

/// <summary>
/// Authenticode <c>SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo }</c>.
/// </summary>
public sealed class SpcIndirectDataContent
{
    /// <summary>Stable minimal <c>SpcPeImageData</c> SEQUENCE body used by SignTool for PE Authenticode.</summary>
    public static ReadOnlySpan<byte> SpcPeImageDataValue =>
    [
        0x03, 0x01, 0x00, 0xa0, 0x20, 0xa2, 0x1e, 0x80, 0x1c, 0x00, 0x3c, 0x00, 0x3c, 0x00, 0x3c, 0x00,
        0x4f, 0x00, 0x62, 0x00, 0x73, 0x00, 0x6f, 0x00, 0x6c, 0x00, 0x65, 0x00, 0x74, 0x00, 0x65, 0x00,
        0x3e, 0x00, 0x3e, 0x00, 0x3e,
    ];

    /// <summary>
    /// <c>SpcSerializedObject.classId</c> of the CAB <c>SpcLink</c> moniker written by Windows CAB SIP signing (Rust
    /// <c>SPC_CAB_SERIALIZED_OBJECT_CLASS_ID</c>).
    /// </summary>
    public static ReadOnlySpan<byte> SpcCabSerializedObjectClassId =>
    [
        0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 0x05, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6,
    ];

    /// <summary><c>EsdSip.dll</c> SIP GUID <c>{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}</c> in <c>SpcSigInfo</c> octet order.</summary>
    public static ReadOnlySpan<byte> EsdSipGuid =>
    [
        0xc5, 0x53, 0x30, 0x9f, 0x9d, 0x43, 0xf7, 0x4b, 0x8a, 0x77, 0x04, 0xf0, 0x45, 0x0a, 0x1d, 0x9f,
    ];

    /// <summary>Stable MSI / MSIX <c>SpcSigInfo</c> value DER.</summary>
    public static ReadOnlySpan<byte> SpcMsiSigInfoValueDer =>
    [
        0x30, 0x24, 0x02, 0x01, 0x02, 0x04, 0x10, 0xf1, 0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
        0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
    ];

    /// <summary>Stable PowerShell <c>SpcSigInfo</c> value DER observed in <c>signtool sign</c> script signatures.</summary>
    public static ReadOnlySpan<byte> SpcScriptSigInfoValueDer =>
    [
        0x30, 0x26, 0x02, 0x03, 0x01, 0x00, 0x00, 0x04, 0x10, 0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08,
        0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02,
        0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
    ];

    public SpcIndirectDataContent(string dataType, byte[]? dataValue, AlgorithmIdentifier digestAlgorithm, byte[] digest)
    {
        DataType = dataType;
        DataValue = dataValue;
        DigestAlgorithm = digestAlgorithm;
        Digest = digest;
    }

    /// <summary><c>data.type</c> OID (for example <c>SPC_PE_IMAGE_DATA_OBJID</c>).</summary>
    public string DataType { get; }

    /// <summary>Encoded <c>data.value</c> TLV, or <c>null</c> when absent.</summary>
    public byte[]? DataValue { get; }

    /// <summary><c>messageDigest.digestAlgorithm</c>.</summary>
    public AlgorithmIdentifier DigestAlgorithm { get; }

    /// <summary><c>messageDigest.digest</c> octets (the subject digest or MSIX AppX blob).</summary>
    public byte[] Digest { get; }

    /// <summary>Hash kind implied by <see cref="DigestAlgorithm"/>, if supported.</summary>
    public AuthenticodeHashKind? HashKind => AuthenticodeHashKinds.FromOid(DigestAlgorithm.Oid);

    /// <summary>DER encoding.</summary>
    public byte[] Encode()
    {
        var data = DataValue is null
            ? Der.EncodeSequence(Der.EncodeOid(DataType))
            : Der.EncodeSequence(Der.EncodeOid(DataType), DataValue);
        var digestInfo = Der.EncodeSequence(DigestAlgorithm.Encode(), Der.EncodeTlv(0x04, Digest));
        return Der.EncodeSequence(data, digestInfo);
    }

    /// <summary>Clone with a replaced digest of the same length (Rust <c>spc_indirect_data_replace_message_digest</c>).</summary>
    public SpcIndirectDataContent WithDigest(byte[] newDigest)
    {
        if (newDigest.Length != Digest.Length)
        {
            throw new PsignException(
                $"digest length {newDigest.Length} does not match template Authenticode digest field ({Digest.Length} octets)");
        }

        return new SpcIndirectDataContent(DataType, DataValue, DigestAlgorithm, newDigest);
    }

    /// <summary>Parse an encoded <c>SpcIndirectDataContent</c>.</summary>
    public static SpcIndirectDataContent Parse(ReadOnlySpan<byte> der)
    {
        var outer = Der.First(der);
        if (outer is null || outer.Value.Tag != 0x30 || outer.Value.End != der.Length)
        {
            throw new PsignException("SpcIndirectDataContent: expected SEQUENCE");
        }

        var c = Der.Children(der, outer.Value);
        if (c is null || c.Count != 2 || c[0].Tag != 0x30 || c[1].Tag != 0x30)
        {
            throw new PsignException("SpcIndirectDataContent: expected data and messageDigest");
        }

        var data = Der.Children(der, c[0]);
        if (data is null || data.Count is < 1 or > 2 || data[0].Tag != 0x06)
        {
            throw new PsignException("SpcIndirectDataContent: malformed SpcAttributeTypeAndOptionalValue");
        }

        string type = Der.DecodeOid(data[0].Encoded(der)) ?? throw new PsignException("SpcIndirectDataContent: bad type OID");
        byte[]? value = data.Count == 2 ? data[1].Encoded(der).ToArray() : null;

        var di = Der.Children(der, c[1]);
        if (di is null || di.Count != 2 || di[1].Tag != 0x04)
        {
            throw new PsignException("SpcIndirectDataContent: malformed DigestInfo");
        }

        var alg = AlgorithmIdentifier.Parse(di[0].Encoded(der));
        return new SpcIndirectDataContent(type, value, alg, di[1].Value(der).ToArray());
    }

    /// <summary>Decode <c>SpcIndirectDataContent</c> from a <see cref="CmsSignedData"/>'s encapsulated content.</summary>
    public static SpcIndirectDataContent FromSignedData(CmsSignedData sd)
    {
        if (sd.EncapContent is null)
        {
            throw new PsignException("SignedData missing encapsulated content");
        }

        try
        {
            return Parse(sd.EncapContent);
        }
        catch (PsignException e)
        {
            throw new PsignException($"SpcIndirectDataContent: {e.Message}", e);
        }
    }

    private static SpcIndirectDataContent Build(AuthenticodeHashKind kind, byte[] digest, string type, byte[] value, string label)
    {
        if (digest.Length != kind.DigestLength())
        {
            throw new PsignException(
                $"{label} digest length {digest.Length} does not match {Display(kind)} ({kind.DigestLength()} octets)");
        }

        return new SpcIndirectDataContent(type, value, AlgorithmIdentifier.WithNull(kind.Oid()), digest);
    }

    internal static string Display(AuthenticodeHashKind kind) => kind switch
    {
        AuthenticodeHashKind.Sha1 => "Sha1",
        AuthenticodeHashKind.Sha256 => "Sha256",
        AuthenticodeHashKind.Sha384 => "Sha384",
        _ => "Sha512",
    };

    /// <summary>PE image <c>SpcIndirectDataContent</c>.</summary>
    public static SpcIndirectDataContent ForPe(AuthenticodeHashKind kind, byte[] digest) =>
        Build(kind, digest, Oids.SpcPeImageData, Der.EncodeTlv(0x30, SpcPeImageDataValue), "PE");

    /// <summary>
    /// CAB <c>SpcIndirectDataContent</c> (Rust <c>cab_spc_indirect_data</c>). <paramref name="signatureOffset"/> is the
    /// CAB reserve <c>sigpos</c> (equal to the signed <c>cbCabinet</c>); its little-endian <c>u32</c> encoding is hashed
    /// with <paramref name="kind"/> into the <c>SpcLink</c> serialized object exactly as Windows CAB SIP signing does.
    /// </summary>
    public static SpcIndirectDataContent ForCab(AuthenticodeHashKind kind, byte[] digest, uint signatureOffset) =>
        Build(kind, digest, Oids.SpcLink, CabSpcLinkValueDer(kind, signatureOffset), "CAB");

    /// <summary>
    /// <c>SpcLink ::= [1] SpcSerializedObject</c> value for CAB signatures (Rust <c>cab_spc_link_value_der</c>):
    /// <c>classId</c> plus <c>serializedData = SET { SEQUENCE { 1.3.6.1.4.1.311.2.5.1, SET { OCTET STRING H(u32le(sigpos)) } } }</c>.
    /// </summary>
    public static byte[] CabSpcLinkValueDer(AuthenticodeHashKind kind, uint signatureOffset)
    {
        Span<byte> offset = stackalloc byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(offset, signatureOffset);
        var offsetDigest = kind.Hash(offset);
        var attribute = Der.EncodeSequence(
            Der.EncodeOid(Oids.SpcCabSignatureOffsetDigest),
            Der.EncodeTlv(0x31, Der.EncodeTlv(0x04, offsetDigest)));
        var serialized = Der.EncodeTlv(0x31, attribute);
        byte[] classId = Der.EncodeTlv(0x04, SpcCabSerializedObjectClassId);
        byte[] serializedData = Der.EncodeTlv(0x04, serialized);
        return Der.EncodeTlv(0xa1, classId, serializedData);
    }

    /// <summary>
    /// The signature-offset digest carried in a CAB <c>SpcLink</c> serialized object, or <c>null</c> when the
    /// <c>SpcLink</c> is not a serialized object with <see cref="Oids.SpcCabSignatureOffsetDigest"/> (for example the
    /// legacy <c>&lt;&lt;&lt;Obsolete&gt;&gt;&gt;</c> file link). Rust <c>cab_spc_link_signature_offset_digest</c>.
    /// </summary>
    public static byte[]? CabSpcLinkSignatureOffsetDigest(SpcIndirectDataContent indirect)
    {
        if (indirect.DataType != Oids.SpcLink || indirect.DataValue is not { } link)
        {
            return null;
        }

        var (tag, objStart, objEnd, _) = ReadTlv(link, 0, link.Length);
        if (tag != 0xa1)
        {
            return null;
        }

        var (classTag, classStart, classEnd, rest) = ReadTlv(link, objStart, objEnd);
        if (classTag != 0x04 || !link.AsSpan(classStart, classEnd - classStart).SequenceEqual(SpcCabSerializedObjectClassId))
        {
            return null;
        }

        var (serializedTag, serializedStart, serializedEnd, _) = ReadTlv(link, rest, objEnd);
        if (serializedTag != 0x04)
        {
            throw new PsignException("CAB SpcSerializedObject serializedData is not an OCTET STRING");
        }

        var (setTag, attributes, attributesEnd, _) = ReadTlv(link, serializedStart, serializedEnd);
        if (setTag != 0x31)
        {
            throw new PsignException("CAB SpcSerializedObject attributes are not a SET");
        }

        var oidContent = Der.EncodeOid(Oids.SpcCabSignatureOffsetDigest).AsSpan(2);
        while (attributes < attributesEnd)
        {
            var (attrTag, attrStart, attrEnd, next) = ReadTlv(link, attributes, attributesEnd);
            attributes = next;
            if (attrTag != 0x30)
            {
                continue;
            }

            var (oidTag, oidStart, oidEnd, values) = ReadTlv(link, attrStart, attrEnd);
            if (oidTag != 0x06 || !link.AsSpan(oidStart, oidEnd - oidStart).SequenceEqual(oidContent))
            {
                continue;
            }

            var (valuesTag, valuesStart, valuesEnd, _) = ReadTlv(link, values, attrEnd);
            if (valuesTag != 0x31)
            {
                throw new PsignException("CAB signature-offset digest attribute values are not a SET");
            }

            var (digestTag, digestStart, digestEnd, _) = ReadTlv(link, valuesStart, valuesEnd);
            if (digestTag != 0x04)
            {
                throw new PsignException("CAB signature-offset digest is not an OCTET STRING");
            }

            return link.AsSpan(digestStart, digestEnd - digestStart).ToArray();
        }

        return null;
    }

    /// <summary>
    /// Minimal DER TLV split of <c>buf[start..end]</c> (Rust <c>der_read_tlv</c>): tag, value range and the offset of the
    /// remaining input.
    /// </summary>
    private static (byte Tag, int ValueStart, int ValueEnd, int Next) ReadTlv(byte[] buf, int start, int end)
    {
        if (end - start < 2)
        {
            throw new PsignException("truncated DER");
        }

        byte tag = buf[start];
        byte first = buf[start + 1];
        int pos = start + 2;
        long len;
        if (first < 0x80)
        {
            len = first;
        }
        else
        {
            int n = first & 0x7f;
            if (n == 0 || n > 4 || end - pos < n)
            {
                throw new PsignException("unsupported DER length");
            }

            len = 0;
            for (int i = 0; i < n; i++)
            {
                len = (len << 8) | buf[pos + i];
            }

            pos += n;
        }

        if (end - pos < len)
        {
            throw new PsignException("truncated DER value");
        }

        return (tag, pos, pos + (int)len, pos + (int)len);
    }

    /// <summary>
    /// <c>SpcSigInfo ::= SEQUENCE { dwSipVersion INTEGER, gSIPGuid OCTET STRING, five reserved INTEGER 0 }</c> (Rust
    /// <c>spc_sig_info_value_der</c>).
    /// </summary>
    public static byte[] SpcSigInfoValueDer(uint sipVersion, ReadOnlySpan<byte> sipGuid)
    {
        Span<byte> be = stackalloc byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(be, sipVersion);
        int skip = 0;
        while (skip < 3 && be[skip] == 0)
        {
            skip++;
        }

        var version = be[skip..].ToArray();
        if ((version[0] & 0x80) != 0)
        {
            version = [0, .. version];
        }

        var items = new List<byte[]> { Der.EncodeTlv(0x02, version), Der.EncodeTlv(0x04, sipGuid) };
        for (int i = 0; i < 5; i++)
        {
            items.Add(Der.EncodeTlv(0x02, new byte[] { 0 }));
        }

        return Der.EncodeSequence([.. items]);
    }

    /// <summary>
    /// WSH (<c>.vbs</c> / <c>.js</c> / <c>.wsf</c>) script <c>SpcIndirectDataContent</c>: <c>SpcSigInfo</c> version 1 with
    /// the <c>wshext.dll</c> SIP GUID of the script language (Rust <c>wsh_spc_indirect_data</c>).
    /// </summary>
    public static SpcIndirectDataContent ForWsh(Scripts.WshKind wshKind, AuthenticodeHashKind kind, byte[] digest) =>
        Build(kind, digest, Oids.SpcSigInfo, SpcSigInfoValueDer(1, Scripts.WshScript.SipGuid(wshKind)), "WSH script");

    /// <summary>
    /// WIM / ESD image <c>SpcIndirectDataContent</c>: <c>SpcSigInfo</c> version <c>0x10000</c> with the <c>EsdSip.dll</c> SIP
    /// GUID (Rust <c>wim_spc_indirect_data</c>).
    /// </summary>
    public static SpcIndirectDataContent ForWim(AuthenticodeHashKind kind, byte[] digest) =>
        Build(kind, digest, Oids.SpcSigInfo, SpcSigInfoValueDer(0x0001_0000, EsdSipGuid), "WIM/ESD");

    /// <summary>MSI / MSP <c>SpcIndirectDataContent</c>.</summary>
    public static SpcIndirectDataContent ForMsi(AuthenticodeHashKind kind, byte[] digest) =>
        Build(kind, digest, Oids.SpcSigInfo, SpcMsiSigInfoValueDer.ToArray(), "MSI");

    /// <summary>PowerShell-class script <c>SpcIndirectDataContent</c>.</summary>
    public static SpcIndirectDataContent ForScript(AuthenticodeHashKind kind, byte[] digest) =>
        Build(kind, digest, Oids.SpcSigInfo, SpcScriptSigInfoValueDer.ToArray(), "script");

    /// <summary>MSIX / APPX <c>SpcIndirectDataContent</c> carrying the AppX digest blob (any length).</summary>
    public static SpcIndirectDataContent ForMsix(AuthenticodeHashKind kind, byte[] appxBlob) =>
        new(Oids.SpcSigInfo, SpcMsiSigInfoValueDer.ToArray(), AlgorithmIdentifier.WithNull(kind.Oid()), appxBlob);
}
