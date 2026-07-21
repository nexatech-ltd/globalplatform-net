namespace NexaTech.GlobalPlatform;

/// <summary>
/// A case 1–4 short command APDU as a zero-copy view over caller-owned memory.
/// <see cref="Encode"/> serializes into a caller buffer; a stackalloc of
/// <see cref="MaxShortLength"/> bytes covers every short APDU.
/// </summary>
public readonly ref struct CommandApdu(
    byte cla, byte ins, byte p1, byte p2, ReadOnlySpan<byte> data = default, int le = CommandApdu.NoLe)
{
    /// <summary>Sentinel for an absent Le byte (cases 1 and 3).</summary>
    public const int NoLe = -1;

    /// <summary>4-byte header + Lc + 255 data bytes + Le.</summary>
    public const int MaxShortLength = 261;

    public byte Cla { get; } = cla;
    public byte Ins { get; } = ins;
    public byte P1 { get; } = p1;
    public byte P2 { get; } = p2;
    public ReadOnlySpan<byte> Data { get; } = data;

    /// <summary><see cref="NoLe"/> when absent; 0 encodes an Le byte of 0x00 (= up to 256 bytes expected).</summary>
    public int Le { get; } = le;

    public int GetEncodedLength() =>
        4 + (Data.Length > 0 ? 1 + Data.Length : 0) + (Le is not NoLe ? 1 : 0);

    /// <summary>Writes the APDU into <paramref name="destination"/>; returns the byte count.</summary>
    public int Encode(Span<byte> destination)
    {
        if (Data.Length > 0xFF)
        {
            throw new GpException($"Command data of {Data.Length} bytes does not fit a short APDU.");
        }
        if (Le is < NoLe or > 0xFF)
        {
            throw new GpException($"Le {Le} is out of range for a short APDU.");
        }
        var length = GetEncodedLength();
        if (destination.Length < length)
        {
            throw new GpException($"APDU of {length} bytes does not fit the {destination.Length}-byte buffer.");
        }

        destination[0] = Cla;
        destination[1] = Ins;
        destination[2] = P1;
        destination[3] = P2;
        var offset = 4;
        if (Data.Length > 0)
        {
            destination[offset++] = (byte)Data.Length;
            Data.CopyTo(destination[offset..]);
            offset += Data.Length;
        }
        if (Le is not NoLe)
        {
            destination[offset++] = (byte)Le;
        }
        return offset;
    }
}
