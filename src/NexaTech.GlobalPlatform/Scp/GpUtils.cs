// Ported from pro.javacard.gp.GPUtils — © Martin Paljak, LGPL-3.0-or-later
// (splitArray/encodeLength lineage: gpj, © 2009 W. Mostowski / F. Kooman, LGPL).
namespace NexaTech.GlobalPlatform.Scp;

/// <summary>Byte and length helpers used across the secure channels and command builders.</summary>
public static class GpUtils
{
    public static byte[] Concatenate(params byte[][] args)
    {
        var length = args.Sum(a => a.Length);
        var result = new byte[length];
        var pos = 0;
        foreach (var arg in args)
        {
            arg.CopyTo(result, pos);
            pos += arg.Length;
        }
        return result;
    }

    /// <summary>Splits into blocks of at most <paramref name="blockSize"/> bytes (GP LOAD chaining).</summary>
    public static List<byte[]> SplitArray(byte[] array, int blockSize)
    {
        var result = new List<byte[]>();
        for (var offset = 0; offset < array.Length; offset += blockSize)
        {
            var currentLen = Math.Min(array.Length - offset, blockSize);
            result.Add(array.AsSpan(offset, currentLen).ToArray());
        }
        return result;
    }

    /// <summary>BER length encoding (short, 0x81, 0x82, 0x83 forms).</summary>
    public static byte[] EncodeLength(int len) => len switch
    {
        < 0x80 => [(byte)len],
        <= 0xFF => [0x81, (byte)len],
        <= 0xFFFF => [0x82, (byte)(len >> 8), (byte)len],
        _ => [0x83, (byte)(len >> 16), (byte)(len >> 8), (byte)len],
    };

    public static int GetLength(ReadOnlySpan<byte> buffer, int offset)
    {
        var first = buffer[offset] & 0xFF;
        return first switch
        {
            <= 0x80 => first,
            0x81 => buffer[offset + 1] & 0xFF,
            0x82 => ((buffer[offset + 1] & 0xFF) << 8) | (buffer[offset + 2] & 0xFF),
            _ => throw new GpDataException("Invalid length encoding", buffer.Slice(offset, 3)),
        };
    }

    public static int GetLenLen(ReadOnlySpan<byte> buffer, int offset) =>
        (buffer[offset] & 0xFF) <= 0x80 ? 1 : (buffer[offset] & 0xFF) - 0x7F;

    /// <summary>
    /// Encodes the APDU Lc value — one byte, or three bytes (00 hi lo) for extended-length APDUs
    /// when Lc &gt; 255 or Le &gt; 256. Used to build the SCP03 C-MAC input.
    /// </summary>
    public static byte[] EncodeLcLength(int lc, int le) =>
        lc > 255 || le > 256 ? [(byte)(lc >> 16), (byte)(lc >> 8), (byte)lc] : [(byte)lc];
}
