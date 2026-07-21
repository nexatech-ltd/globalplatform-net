// Ported from pro.javacard.gp.GPDataException — © 2015-2017 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform;

/// <summary>Thrown when card data cannot be parsed; carries the offending bytes in the message.</summary>
public sealed class GpDataException : GpException
{
    public GpDataException(string message) : base(message) { }

    public GpDataException(string message, ReadOnlySpan<byte> data)
        : base($"{message}: {(data.Length == 0 ? "" : Convert.ToHexString(data))}") { }
}
