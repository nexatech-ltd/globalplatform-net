// Ported from pro.javacard.gp.emv.DGIData — © 2025 Martin Paljak, LGPL-3.0-or-later.
// (EMV builds on top of GlobalPlatform — it was Visa Open Platform.)
namespace NexaTech.GlobalPlatform.Emv;

/// <summary>A concrete DGI block for STORE DATA personalization: tag, value, and encryption type.</summary>
public sealed class DgiData : IEquatable<DgiData>
{
    public enum EncryptionType
    {
        Plaintext,
        Padding,   // encrypted with padding
        NoPadding, // encrypted without padding
    }

    private readonly byte[] _tag;
    private readonly byte[] _value;

    public DgiData(ReadOnlySpan<byte> tag, ReadOnlySpan<byte> value, EncryptionType type)
    {
        _tag = tag.ToArray();
        _value = value.ToArray();
        Type = type;
    }

    public byte[] Tag => (byte[])_tag.Clone();
    public byte[] Value => (byte[])_value.Clone();
    public EncryptionType Type { get; }

    /// <summary>DGI length encoding: one byte up to 254, else 0xFF followed by a 2-byte big-endian length.</summary>
    public static byte[] Length(int len) =>
        len <= 254 ? [(byte)len] : [0xFF, (byte)(len >> 8), (byte)len];

    /// <summary>Parses "DGIXXXX=YY..YY" lines; the type of each DGI comes from the oracle.</summary>
    public static List<DgiData> Parse(IEnumerable<string> lines, Func<byte[], EncryptionType> typeOracle)
    {
        var entries = new List<DgiData>();
        foreach (var line in lines)
        {
            var s = line.Trim();
            if (s.Length == 0 || s.StartsWith("//", StringComparison.Ordinal) || s.StartsWith('#'))
            {
                continue;
            }
            if (!s.StartsWith("DGI", StringComparison.OrdinalIgnoreCase) || s.Length < 8 || s[7] != '=')
            {
                throw new GpException($"Invalid DGI file line: {line}");
            }
            byte[] tag;
            byte[] value;
            try
            {
                tag = Convert.FromHexString(s.AsSpan(3, 4));
                value = Convert.FromHexString(s.AsSpan(8));
            }
            catch (FormatException)
            {
                throw new GpException($"Invalid DGI file line: {line}");
            }
            entries.Add(new DgiData(tag, value, typeOracle(tag)));
        }
        return entries;
    }

    public static List<DgiData> ParseFile(string path, Func<byte[], EncryptionType> typeOracle) =>
        Parse(File.ReadLines(path), typeOracle);

    public bool Equals(DgiData? other) =>
        other is not null && Type == other.Type
        && _tag.AsSpan().SequenceEqual(other._tag) && _value.AsSpan().SequenceEqual(other._value);

    public override bool Equals(object? obj) => Equals(obj as DgiData);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_tag);
        hash.AddBytes(_value);
        hash.Add(Type);
        return hash.ToHashCode();
    }

    public override string ToString() => $"({Type}) DGI {Convert.ToHexString(_tag)}={Convert.ToHexString(_value)}";
}
