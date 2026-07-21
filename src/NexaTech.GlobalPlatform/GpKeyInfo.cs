// Ported from pro.javacard.gp.GPKeyInfo — © 2015-2017 Martin Paljak, LGPL-3.0-or-later.
using NexaTech.GlobalPlatform.Tlv;

namespace NexaTech.GlobalPlatform;

/// <summary>Key type codes from the Key Information Template (GP 2.1.1 §9.1.6, GP 2.2.1/2.3.1 §11.1.8).</summary>
public enum GpKeyType
{
    Private,
    Extended,
    RfuSymmetrical,
    RfuAsymmetrical,
    Des3,
    Des3Reserved,
    Des3Cbc,
    DesEcb,
    DesCbc,
    PskTls,
    Aes,
    HmacSha1,
    HmacSha1_160,
    RsaPubE,
    RsaPubN,
    RsaPrivN,
    RsaPrivD,
    RsaPrivP,
    RsaPrivQ,
    RsaPrivPq,
    RsaPrivDp1,
    RsaPrivDq1,
    EcPub,
    EcPriv,
    EcFieldP,
    EcFieldA,
    EcFieldB,
    EcFieldG,
    EcFieldN,
    EcFieldK,
    EcParamRef,
}

public static class GpKeyTypes
{
    /// <summary>Maps a key-type byte to its <see cref="GpKeyType"/>, collapsing the RFU/private ranges.</summary>
    public static GpKeyType? Get(int type)
    {
        if (type is >= 0x00 and <= 0x7F) return GpKeyType.Private;
        if (type == 0x86 || type == 0x87 || type is >= 0x89 and <= 0x8F || type is >= 0x92 and <= 0x9F)
            return GpKeyType.RfuSymmetrical;
        if (type is >= 0xA9 and <= 0xAF or >= 0xB8 and <= 0xEF or >= 0xF1 and <= 0xFE)
            return GpKeyType.RfuAsymmetrical;
        return type switch
        {
            0xFF => GpKeyType.Extended,
            0x80 => GpKeyType.Des3,
            0x81 => GpKeyType.Des3Reserved,
            0x82 => GpKeyType.Des3Cbc,
            0x83 => GpKeyType.DesEcb,
            0x84 => GpKeyType.DesCbc,
            0x85 => GpKeyType.PskTls,
            0x88 => GpKeyType.Aes,
            0x90 => GpKeyType.HmacSha1,
            0x91 => GpKeyType.HmacSha1_160,
            0xA0 => GpKeyType.RsaPubE,
            0xA1 => GpKeyType.RsaPubN,
            0xA2 => GpKeyType.RsaPrivN,
            0xA3 => GpKeyType.RsaPrivD,
            0xA4 => GpKeyType.RsaPrivP,
            0xA5 => GpKeyType.RsaPrivQ,
            0xA6 => GpKeyType.RsaPrivPq,
            0xA7 => GpKeyType.RsaPrivDp1,
            0xA8 => GpKeyType.RsaPrivDq1,
            0xB0 => GpKeyType.EcPub,
            0xB1 => GpKeyType.EcPriv,
            0xB2 => GpKeyType.EcFieldP,
            0xB3 => GpKeyType.EcFieldA,
            0xB4 => GpKeyType.EcFieldB,
            0xB5 => GpKeyType.EcFieldG,
            0xB6 => GpKeyType.EcFieldN,
            0xB7 => GpKeyType.EcFieldK,
            0xF0 => GpKeyType.EcParamRef,
            _ => null,
        };
    }

    public static bool IsValid(GpKeyType key) =>
        key is not (GpKeyType.Private or GpKeyType.RfuAsymmetrical or GpKeyType.RfuSymmetrical);
}

/// <summary>Metadata for one key slot, parsed from a Key Information Template (tag E0).</summary>
public sealed class GpKeyInfo
{
    public int Version { get; }
    public int Id { get; }
    public int Length { get; }
    public GpKeyType Type { get; }

    private GpKeyInfo(int version, int id, int length, GpKeyType type)
    {
        Version = version;
        Id = id;
        Length = length;
        Type = type;
    }

    private GpKeyInfo(int version, int id, List<GpKeyInfoElement> elements)
    {
        Version = version;
        Id = id;
        var valid = elements.Where(e => GpKeyTypes.IsValid(e.Key)).ToList();
        if (valid.Count == 0)
        {
            throw new ArgumentException("No key elements!");
        }
        if (valid.Count == 1)
        {
            Length = valid[0].KeyLength;
            Type = valid[0].Key;
        }
        else
        {
            var rsa = valid.FirstOrDefault(e => e.Key == GpKeyType.RsaPubN);
            var ecc = valid.FirstOrDefault(e => e.Key is GpKeyType.EcPriv or GpKeyType.EcPub);
            if (rsa is not null)
            {
                Length = rsa.KeyLength;
                Type = GpKeyType.RsaPubN;
            }
            else if (ecc is not null)
            {
                Length = ecc.KeyLength;
                Type = ecc.Key;
            }
            else
            {
                throw new GpDataException("Multiple unsupported elements in key info template");
            }
        }
    }

    // GP 2.1.1 9.3.3.1 / GP 2.2.1 11.3.3.1 and 11.1.8
    public static List<GpKeyInfo> ParseTemplate(ReadOnlySpan<byte> data)
    {
        var result = new List<GpKeyInfo>();
        if (data.Length == 0 || !BerTlvReader.TryFindTag(data, 0xE0, out var template))
        {
            return result;
        }

        var reader = new BerTlvReader(template);
        while (reader.TryReadNext(out var key))
        {
            if (key.Tag != 0xC0)
            {
                continue;
            }
            var tmpl = key.Value;
            if (tmpl.Length == 0)
            {
                continue; // Fresh SSD with an empty template.
            }
            if (tmpl.Length < 4)
            {
                throw new GpDataException("Key info template shorter than 4 bytes", tmpl);
            }

            var offset = 0;
            var id = tmpl[offset++] & 0xFF;
            var version = tmpl[offset++] & 0xFF;
            var extended = tmpl[offset] == 0xFF;

            var elements = new List<GpKeyInfoElement>();
            for (; offset + (extended ? 4 : 0) < tmpl.Length;)
            {
                var element = extended
                    ? GpKeyInfoElement.FromExtendedBytes(tmpl, offset)
                    : GpKeyInfoElement.FromBytes(tmpl, offset);
                elements.Add(element);
                offset += element.TemplateLength;
            }

            result.Add(new GpKeyInfo(version, id, elements));
        }
        return result;
    }

    public override string ToString()
    {
        var s = $"type={Type}";
        if (Version is >= 1 and <= 0x7F) s += $" version={Version}";
        if (Id is >= 0 and <= 0x7F) s += $" id={Id}";
        return s + $" len={Length}";
    }

    public sealed class GpKeyInfoElement
    {
        public GpKeyType Key { get; }
        public int KeyLength { get; }
        public int TemplateLength { get; }

        private GpKeyInfoElement(GpKeyType key, int keyLength, int templateLength)
        {
            Key = key;
            KeyLength = keyLength;
            TemplateLength = templateLength;
        }

        private static GpKeyType Resolve(int code) =>
            GpKeyTypes.Get(code) ?? throw new GpDataException($"Unknown key type 0x{code:X2}");

        public static GpKeyInfoElement FromBytes(ReadOnlySpan<byte> buf, int offset)
        {
            if (buf[offset] == 0xFF)
            {
                var key = Resolve(buf[offset + 1] & 0xFF);
                var keyLength = ((buf[offset + 2] & 0xFF) << 8) + (buf[offset + 3] & 0xFF);
                return new GpKeyInfoElement(key, keyLength, 4);
            }
            else
            {
                var key = Resolve(buf[offset] & 0xFF);
                // GP 2.3.1 p.162: length '00' means "greater than or equal to 256 bytes".
                var l = buf[offset + 1] & 0xFF;
                return new GpKeyInfoElement(key, l == 0x00 ? 256 : l, 2);
            }
        }

        public static GpKeyInfoElement FromExtendedBytes(ReadOnlySpan<byte> buf, int offset)
        {
            int templateLength;
            if (buf[offset] != 0xFF)
            {
                templateLength = 3;
            }
            else
            {
                offset++; // consume the 0xFF extended indicator
                templateLength = 4;
            }
            var key = Resolve(buf[offset] & 0xFF);
            var keyLength = ((buf[offset + 1] & 0xFF) << 8) + (buf[offset + 2] & 0xFF);
            return new GpKeyInfoElement(key, keyLength, templateLength);
        }

        public override string ToString() =>
            $"GpKeyInfoElement{{key={Key}, keyLength={KeyLength}, templateLength={TemplateLength}}}";
    }
}
