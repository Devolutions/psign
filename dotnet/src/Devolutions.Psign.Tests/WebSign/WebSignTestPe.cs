using System.Buffers.Binary;
using System.Formats.Asn1;
using Devolutions.Psign.WebSign;
using Xunit;

namespace Devolutions.Psign.Tests.WebSign;

/// <summary>
/// Builds edge-case WebSign inputs from the Authenticode fixtures: extra PKCS#7 certificate entries, extra
/// unauthenticated attributes (in a given, possibly unsorted, order) and patched PE header fields. Mirrors the
/// helpers in the Rust <c>psign_websign::format</c> unit tests.
/// </summary>
internal static class WebSignTestPe
{
    private static readonly Asn1Tag ContextZero = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag ContextOne = new(TagClass.ContextSpecific, 1, isConstructed: true);

    /// <summary>A payload that parses: zero signature, kid of 0x01 bytes, key domain <c>example.com</c>.</summary>
    public static byte[] SamplePayload()
    {
        var payload = new byte[WebSignFormat.PayloadLength];
        payload.AsSpan(64, 32).Fill(1);
        WebSignFormat.KeyDomainField("example.com").CopyTo(payload, 96);
        return payload;
    }

    /// <summary>The body of every certificate table entry (bytes 8..dwLength, as the WebSign walkers see them).</summary>
    public static List<byte[]> EntryBodies(byte[] pe)
    {
        var layout = WebSignFormat.Layout(pe);
        var bodies = new List<byte[]>();
        int offset = layout.CertOffset;
        while (offset < layout.CertOffset + layout.CertSize)
        {
            int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(offset));
            bodies.Add(pe.AsSpan(offset + 8, length - 8).ToArray());
            offset += (length + 7) & ~7;
        }

        return bodies;
    }

    /// <summary>
    /// <paramref name="pe"/> (whose certificate table ends the file) with its table replaced by PKCS#7 entries holding
    /// <paramref name="bodies"/>, using the first entry's <c>dwLength</c> padding convention.
    /// </summary>
    public static byte[] WithPkcs7Entries(byte[] pe, params byte[][] bodies)
    {
        var layout = WebSignFormat.Layout(pe);
        Assert.Equal(pe.Length, layout.CertOffset + layout.CertSize);
        bool lengthCountsPadding = BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(layout.CertOffset)) % 8 == 0;
        var table = new List<byte>();
        foreach (var body in bodies)
        {
            int exact = 8 + body.Length;
            int padded = (exact + 7) & ~7;
            var entry = new byte[padded];
            BinaryPrimitives.WriteUInt32LittleEndian(entry, (uint)(lengthCountsPadding ? padded : exact));
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(4), 0x0200);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(6), 0x0002);
            body.CopyTo(entry, 8);
            table.AddRange(entry);
        }

        byte[] output = [.. pe.AsSpan(0, layout.CertOffset), .. table];
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(layout.SecurityDirOffset + 4), (uint)table.Count);
        return output;
    }

    /// <summary>A placeholder attribute <c>{ 1.2.3.last, SET { OCTET STRING [valueLength] } }</c>.</summary>
    public static byte[] TestAttribute(byte last, int valueLength)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier($"1.2.3.{last}");
            using (writer.PushSetOf())
            {
                writer.WriteOctetString(Enumerable.Repeat((byte)0xAB, valueLength).ToArray());
            }
        }

        return writer.Encode();
    }

    /// <summary>The first SignerInfo's unauthenticated attributes, in encoded order.</summary>
    public static List<byte[]> UnsignedAttrs(byte[] pkcs7) => Split(pkcs7).Attrs.Select(a => a.ToArray()).ToList();

    /// <summary><paramref name="pkcs7"/> with <paramref name="extra"/> appended, as given, to the first SignerInfo's unauthenticated attributes.</summary>
    public static byte[] WithUnsignedAttrs(byte[] pkcs7, params byte[][] extra)
    {
        var (contentType, signedDataFields, signerFields, attrs, otherSigners) = Split(pkcs7);
        attrs.AddRange(extra.Select(e => (ReadOnlyMemory<byte>)e));

        // BER: AsnWriter keeps SET OF elements in the given (possibly unsorted) order; lengths stay minimal.
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(contentType.Span);
            using (writer.PushSequence(ContextZero))
            using (writer.PushSequence())
            {
                foreach (var field in signedDataFields)
                {
                    writer.WriteEncodedValue(field.Span);
                }

                using (writer.PushSetOf())
                {
                    using (writer.PushSequence())
                    {
                        foreach (var field in signerFields)
                        {
                            writer.WriteEncodedValue(field.Span);
                        }

                        if (attrs.Count > 0)
                        {
                            using (writer.PushSequence(ContextOne))
                            {
                                foreach (var attr in attrs)
                                {
                                    writer.WriteEncodedValue(attr.Span);
                                }
                            }
                        }
                    }

                    foreach (var other in otherSigners)
                    {
                        writer.WriteEncodedValue(other.Span);
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static (ReadOnlyMemory<byte> ContentType, List<ReadOnlyMemory<byte>> SignedDataFields, List<ReadOnlyMemory<byte>> SignerFields, List<ReadOnlyMemory<byte>> Attrs, List<ReadOnlyMemory<byte>> OtherSigners) Split(byte[] pkcs7)
    {
        var contentInfo = new AsnReader(pkcs7, AsnEncodingRules.BER).ReadSequence();
        var contentType = contentInfo.ReadEncodedValue();
        var signedData = contentInfo.ReadSequence(ContextZero).ReadSequence();
        var signedDataFields = new List<ReadOnlyMemory<byte>>();
        while (signedData.HasData)
        {
            signedDataFields.Add(signedData.ReadEncodedValue());
        }

        var signerInfos = new AsnReader(signedDataFields[^1], AsnEncodingRules.BER).ReadSetOf(skipSortOrderValidation: true);
        signedDataFields.RemoveAt(signedDataFields.Count - 1);
        var first = signerInfos.ReadSequence();
        var signerFields = new List<ReadOnlyMemory<byte>>();
        var attrs = new List<ReadOnlyMemory<byte>>();
        while (first.HasData)
        {
            if (first.PeekTag() == ContextOne)
            {
                var unsigned = first.ReadSequence(ContextOne);
                while (unsigned.HasData)
                {
                    attrs.Add(unsigned.ReadEncodedValue());
                }
            }
            else
            {
                signerFields.Add(first.ReadEncodedValue());
            }
        }

        var otherSigners = new List<ReadOnlyMemory<byte>>();
        while (signerInfos.HasData)
        {
            otherSigners.Add(signerInfos.ReadEncodedValue());
        }

        return (contentType, signedDataFields, signerFields, attrs, otherSigners);
    }

    /// <summary><paramref name="pe"/> with a little-endian value written at <paramref name="offset"/>.</summary>
    public static byte[] Patched(byte[] pe, int offset, uint value, int size)
    {
        var copy = (byte[])pe.Clone();
        if (size == 2)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(copy.AsSpan(offset), (ushort)value);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(offset), value);
        }

        return copy;
    }

    /// <summary>Offsets of <c>e_lfanew</c>'s target, the optional header and its data directories.</summary>
    public static (int PeOffset, int Optional, int DataDirs) HeaderOffsets(byte[] pe)
    {
        int peOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(0x3C));
        int optional = peOffset + 24;
        int dataDirs = optional + (BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(optional)) == 0x20B ? 112 : 96);
        return (peOffset, optional, dataDirs);
    }

    /// <summary>The first <c>y</c> in 2, 3, … whose encoding is not on the curve.</summary>
    public static byte[] OffCurvePublicKey()
    {
        for (byte y = 2; ; y++)
        {
            var key = new byte[32];
            key[0] = y;
            if (!Ed25519.IsValidPublicKey(key))
            {
                return key;
            }
        }
    }
}
