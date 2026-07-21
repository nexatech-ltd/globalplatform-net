namespace NexaTech.GlobalPlatform.Tlv;

/// <summary>
/// Forward-only BER-TLV cursor over a <see cref="ReadOnlySpan{Byte}"/> — zero allocations,
/// modeled on <c>Utf8JsonReader</c>. Handles multi-byte tags (up to 4 bytes) and long-form
/// lengths (0x81/0x82); rejects indefinite length (0x80) and length-of-length above 2, which
/// never occur in GlobalPlatform data.
/// </summary>
public ref struct BerTlvReader(ReadOnlySpan<byte> data)
{
    private const int MaxSearchDepth = 16;

    private ReadOnlySpan<byte> _remaining = data;

    public readonly bool HasData => !_remaining.IsEmpty;

    /// <summary>Decodes the next element. Throws <see cref="TlvException"/> on malformed input.</summary>
    public BerTlv ReadNext()
    {
        if (_remaining.IsEmpty)
        {
            throw new TlvException("No TLV data left to read.");
        }
        if (!TryReadNextCore(out var tlv, out var error))
        {
            throw new TlvException(error);
        }
        return tlv;
    }

    /// <summary>False at end of data OR on malformed input (use <see cref="ReadNext"/> to distinguish).</summary>
    public bool TryReadNext(out BerTlv tlv)
    {
        if (_remaining.IsEmpty)
        {
            tlv = default;
            return false;
        }
        return TryReadNextCore(out tlv, out _);
    }

    // foreach support: foreach (var tlv in new BerTlvReader(span)) { … }
    public readonly BerTlvReader GetEnumerator() => this;
    public BerTlv Current { get; private set; }

    public bool MoveNext()
    {
        if (!TryReadNext(out var tlv))
        {
            return false;
        }
        Current = tlv;
        return true;
    }

    /// <summary>
    /// Depth-first search for <paramref name="tag"/>, descending into constructed elements —
    /// the span-based replacement for <c>ApduParser.ExtractTag</c>. Malformed regions end the
    /// search of their branch rather than throwing.
    /// </summary>
    public static bool TryFindTag(ReadOnlySpan<byte> data, uint tag, out ReadOnlySpan<byte> value) =>
        TryFindTag(data, tag, depth: 0, out value);

    /// <summary>As <see cref="TryFindTag"/>, but throws <see cref="TlvException"/> when absent.</summary>
    public static ReadOnlySpan<byte> FindTag(ReadOnlySpan<byte> data, uint tag) =>
        TryFindTag(data, tag, out var value)
            ? value
            : throw new TlvException($"Tag 0x{tag:X2} not found.");

    private static bool TryFindTag(ReadOnlySpan<byte> data, uint tag, int depth, out ReadOnlySpan<byte> value)
    {
        if (depth < MaxSearchDepth)
        {
            var reader = new BerTlvReader(data);
            while (reader.TryReadNext(out var tlv))
            {
                if (tlv.Tag == tag)
                {
                    value = tlv.Value;
                    return true;
                }
                if (tlv.IsConstructed && !tlv.Value.IsEmpty
                    && TryFindTag(tlv.Value, tag, depth + 1, out value))
                {
                    return true;
                }
            }
        }
        value = default;
        return false;
    }

    private bool TryReadNextCore(out BerTlv tlv, out string error)
    {
        tlv = default;
        error = "";
        var s = _remaining;
        var index = 0;

        // Tag: bit 0x20 = constructed; low 5 bits all set = multi-byte tag, continuation bit 0x80.
        var first = s[index++];
        uint tag = first;
        var constructed = (first & 0x20) != 0;
        if ((first & 0x1F) == 0x1F)
        {
            byte b;
            do
            {
                if (index == s.Length)
                {
                    error = "Truncated multi-byte tag.";
                    return false;
                }
                if (index == 4)
                {
                    error = "Tags longer than 4 bytes are not supported.";
                    return false;
                }
                b = s[index++];
                tag = (tag << 8) | b;
            } while ((b & 0x80) != 0);
        }

        // Length: short form, or long form 0x81/0x82. GP data is always definite-length.
        if (index == s.Length)
        {
            error = $"Tag 0x{tag:X2} has no length byte.";
            return false;
        }
        var lengthByte = s[index++];
        int length;
        if (lengthByte < 0x80)
        {
            length = lengthByte;
        }
        else if (lengthByte == 0x80)
        {
            error = $"Tag 0x{tag:X2} uses indefinite length, which BER-TLV for GP forbids.";
            return false;
        }
        else
        {
            var lengthOfLength = lengthByte & 0x7F;
            if (lengthOfLength > 2)
            {
                error = $"Tag 0x{tag:X2} declares a {lengthOfLength}-byte length; only 1–2 supported.";
                return false;
            }
            if (index + lengthOfLength > s.Length)
            {
                error = $"Tag 0x{tag:X2} has a truncated long-form length.";
                return false;
            }
            length = 0;
            for (var i = 0; i < lengthOfLength; i++)
            {
                length = (length << 8) | s[index++];
            }
        }

        if (index + length > s.Length)
        {
            error = $"Tag 0x{tag:X2} declares {length} value bytes but only {s.Length - index} remain.";
            return false;
        }

        tlv = new BerTlv(tag, constructed, s.Slice(index, length));
        _remaining = s[(index + length)..];
        return true;
    }
}
