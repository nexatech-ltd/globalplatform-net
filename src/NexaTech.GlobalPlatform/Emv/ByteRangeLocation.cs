// Ported from pro.javacard.gp.data.ByteRangeLocation — © 2025 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Emv;

/// <summary>The position of a data slice inside a byte array.</summary>
public abstract record ByteRangeLocation
{
    private ByteRangeLocation() { }

    public sealed record OffsetLength(int Offset, int Length) : ByteRangeLocation;

    public sealed record From(int Offset) : ByteRangeLocation;

    public static From At(int offset) => new(offset);

    public static OffsetLength At(int offset, int length) => new(offset, length);

    public static byte[] Extract(byte[] bytes, ByteRangeLocation location) => location switch
    {
        OffsetLength ol => bytes[ol.Offset..(ol.Offset + ol.Length)],
        From from => bytes[from.Offset..],
        _ => throw new ArgumentException("Unknown ByteRangeLocation type", nameof(location)),
    };
}
