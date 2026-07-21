// Command APDU parse/encode (short + extended), mirroring apdu4j.core.CommandAPDU semantics
// as relied on by the ported GlobalPlatformPro secure channels.
namespace NexaTech.GlobalPlatform.Scp;

/// <summary>A command APDU decomposed into its fields. Ne is 0 when no Le is present.</summary>
public readonly record struct ParsedCommand(int Cla, int Ins, int P1, int P2, byte[] Data, int Ne);

/// <summary>Encodes and decodes command APDUs. The application commands wrapped by the secure
/// channels are short; the encoder also emits extended-length APDUs when the wrapped payload grows
/// past 255 bytes.</summary>
public static class ApduCodec
{
    /// <summary>Parses a short command APDU (cases 1–4). Throws on extended-length input.</summary>
    public static ParsedCommand ParseCommand(ReadOnlySpan<byte> a)
    {
        if (a.Length < 4)
        {
            throw new GpException($"Command APDU must be at least 4 bytes, got {a.Length}.");
        }
        int cla = a[0], ins = a[1], p1 = a[2], p2 = a[3];
        if (a.Length == 4)
        {
            return new ParsedCommand(cla, ins, p1, p2, [], 0); // case 1
        }

        var b1 = a[4] & 0xFF;
        if (a.Length == 5)
        {
            return new ParsedCommand(cla, ins, p1, p2, [], b1 == 0 ? 256 : b1); // case 2 short
        }
        if (b1 == 0)
        {
            throw new GpException("Extended-length command APDUs are not supported as wrap input.");
        }

        var lc = b1;
        if (a.Length == 5 + lc)
        {
            return new ParsedCommand(cla, ins, p1, p2, a.Slice(5, lc).ToArray(), 0); // case 3
        }
        if (a.Length == 5 + lc + 1)
        {
            var le = a[^1] & 0xFF;
            return new ParsedCommand(cla, ins, p1, p2, a.Slice(5, lc).ToArray(), le == 0 ? 256 : le); // case 4
        }
        throw new GpException($"Malformed short command APDU of {a.Length} bytes (Lc={lc}).");
    }

    /// <summary>Encodes a command APDU, choosing short or extended-length form as needed.</summary>
    public static byte[] EncodeCommand(int cla, int ins, int p1, int p2, ReadOnlySpan<byte> data, int ne)
    {
        var lc = data.Length;
        using var bo = new MemoryStream();
        bo.WriteByte((byte)cla);
        bo.WriteByte((byte)ins);
        bo.WriteByte((byte)p1);
        bo.WriteByte((byte)p2);

        if (lc <= 255 && ne <= 256)
        {
            if (lc > 0)
            {
                bo.WriteByte((byte)lc);
                bo.Write(data);
            }
            if (ne > 0)
            {
                bo.WriteByte((byte)(ne == 256 ? 0 : ne));
            }
        }
        else
        {
            if (lc > 0)
            {
                bo.WriteByte(0x00);
                bo.WriteByte((byte)(lc >> 8));
                bo.WriteByte((byte)lc);
                bo.Write(data);
                if (ne > 0)
                {
                    bo.WriteByte((byte)(ne == 65536 ? 0 : ne >> 8));
                    bo.WriteByte((byte)ne);
                }
            }
            else if (ne > 0)
            {
                bo.WriteByte(0x00);
                bo.WriteByte((byte)(ne == 65536 ? 0 : ne >> 8));
                bo.WriteByte((byte)ne);
            }
        }
        return bo.ToArray();
    }
}
