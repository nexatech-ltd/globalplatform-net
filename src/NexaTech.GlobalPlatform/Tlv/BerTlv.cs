namespace NexaTech.GlobalPlatform.Tlv;

/// <summary>
/// One decoded BER-TLV element. <see cref="Value"/> is a slice of the original input — zero copy,
/// so the element must not outlive the buffer it was parsed from (the compiler enforces this).
/// </summary>
public readonly ref struct BerTlv
{
    internal BerTlv(uint tag, bool isConstructed, ReadOnlySpan<byte> value)
    {
        Tag = tag;
        IsConstructed = isConstructed;
        Value = value;
    }

    /// <summary>Tag bytes packed big-endian, e.g. 0x6F, 0x9F7F, 0x5F2D.</summary>
    public uint Tag { get; }

    /// <summary>Bit 0x20 of the first tag byte — the value holds nested TLV elements.</summary>
    public bool IsConstructed { get; }

    public ReadOnlySpan<byte> Value { get; }

    /// <summary>Cursor over the nested TLV elements. Throws for primitive elements.</summary>
    public BerTlvReader EnumerateChildren() => IsConstructed
        ? new BerTlvReader(Value)
        : throw new TlvException($"Tag 0x{Tag:X2} is primitive and has no child elements.");

    /// <summary>Looks for a direct child (one level deep, no recursion).</summary>
    public bool TryFindChild(uint tag, out BerTlv child)
    {
        if (IsConstructed)
        {
            var reader = new BerTlvReader(Value);
            while (reader.TryReadNext(out var tlv))
            {
                if (tlv.Tag == tag)
                {
                    child = tlv;
                    return true;
                }
            }
        }
        child = default;
        return false;
    }

    /// <summary>The value as a single byte. Throws unless the value is exactly 1 byte.</summary>
    public byte AsByte() => Value.Length == 1
        ? Value[0]
        : throw new TlvException($"Tag 0x{Tag:X2} value is {Value.Length} bytes, expected 1.");

    /// <summary>The value as a big-endian 16-bit integer. Throws unless exactly 2 bytes.</summary>
    public ushort AsUInt16BigEndian() => Value.Length == 2
        ? (ushort)((Value[0] << 8) | Value[1])
        : throw new TlvException($"Tag 0x{Tag:X2} value is {Value.Length} bytes, expected 2.");
}
