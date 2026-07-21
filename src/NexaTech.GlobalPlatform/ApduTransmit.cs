namespace NexaTech.GlobalPlatform;

/// <summary>
/// Sends a command APDU and writes the full response (data ‖ SW1 SW2) into
/// <paramref name="response"/>, returning the number of bytes written. The buffer is
/// caller-owned; <see cref="ApduTransport.MaxResponseLength"/> bytes suffice for any short APDU.
/// </summary>
public delegate int ApduTransmit(ReadOnlySpan<byte> command, Span<byte> response);

/// <summary>Bridges between the span-based <see cref="ApduTransmit"/> and array-based transports.</summary>
public static class ApduTransport
{
    /// <summary>Maximum short-APDU response: 256 data bytes + SW1 SW2.</summary>
    public const int MaxResponseLength = 258;

    /// <summary>
    /// Wraps the array-based PC/SC seam (<c>Func&lt;byte[], byte[]&gt;</c>) common in PC/SC host
    /// applications. The two array allocations per exchange happen here and nowhere else.
    /// </summary>
    public static ApduTransmit FromArrayTransmit(Func<byte[], byte[]> transmit)
    {
        ArgumentNullException.ThrowIfNull(transmit);
        return (command, response) =>
        {
            var raw = transmit(command.ToArray());
            if (raw.Length > response.Length)
            {
                throw new GpException(
                    $"Response of {raw.Length} bytes exceeds the {response.Length}-byte buffer.");
            }
            raw.CopyTo(response);
            return raw.Length;
        };
    }
}
