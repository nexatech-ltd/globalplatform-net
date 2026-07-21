namespace NexaTech.GlobalPlatform;

/// <summary>A parsed response APDU: the data as a zero-copy slice plus the status word.</summary>
public readonly ref struct ResponseApdu
{
    private ResponseApdu(ReadOnlySpan<byte> data, ushort rawStatus)
    {
        Data = data;
        RawStatus = rawStatus;
    }

    public ReadOnlySpan<byte> Data { get; }

    /// <summary>Exact SW1 SW2 — preserves the low byte of the 61xx/6Cxx families.</summary>
    public ushort RawStatus { get; }

    /// <summary>Status word with the 61xx/6Cxx families collapsed to their enum member.</summary>
    public StatusWord Status => RawStatus.ToStatusWord();

    public bool IsSuccess => Status == StatusWord.Success;

    /// <summary>Splits raw wire bytes into data ‖ SW1 SW2. Throws on responses shorter than 2 bytes.</summary>
    public static ResponseApdu Parse(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 2)
        {
            throw new GpException($"Response APDU must be at least 2 bytes, got {raw.Length}.");
        }
        return new(raw[..^2], (ushort)((raw[^2] << 8) | raw[^1]));
    }

    /// <summary>Throws <see cref="GpStatusException"/> unless the status is 9000.</summary>
    public void ThrowIfError(string operation)
    {
        if (!IsSuccess)
        {
            throw new GpStatusException(operation, RawStatus);
        }
    }
}
