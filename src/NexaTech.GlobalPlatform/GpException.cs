namespace NexaTech.GlobalPlatform;

/// <summary>Base error for the GlobalPlatform library.</summary>
public class GpException(string message) : Exception(message);

/// <summary>The card answered an APDU with an unexpected status word.</summary>
public sealed class GpStatusException(string operation, ushort rawStatus)
    : GpException($"{operation} failed with SW 0x{rawStatus:X4} ({rawStatus.ToStatusWord().Describe()}).")
{
    public string Operation { get; } = operation;

    /// <summary>Exact SW1 SW2 as sent by the card.</summary>
    public ushort RawStatus { get; } = rawStatus;

    public StatusWord Status => RawStatus.ToStatusWord();
}
