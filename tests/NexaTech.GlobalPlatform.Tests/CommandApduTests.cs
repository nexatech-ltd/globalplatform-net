using NexaTech.GlobalPlatform;

namespace NexaTech.GlobalPlatform.Tests;

public class CommandApduTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static byte[] Encode(CommandApdu apdu)
    {
        Span<byte> buffer = stackalloc byte[CommandApdu.MaxShortLength];
        var length = apdu.Encode(buffer);
        return buffer[..length].ToArray();
    }

    [Fact]
    public void Encode_Case1_WritesHeaderOnly()
    {
        var encoded = Encode(new CommandApdu(0x80, 0xF2, 0x80, 0x02));

        Assert.Equal(Hex("80F28002"), encoded);
    }

    [Fact]
    public void Encode_Case2_AppendsLeByte()
    {
        // SELECT ISD as CardReaderService sends it: no data, Le 00.
        var encoded = Encode(new CommandApdu(0x00, 0xA4, 0x04, 0x00, le: 0));

        Assert.Equal(Hex("00A4040000"), encoded);
    }

    [Fact]
    public void Encode_Case3_AppendsLcAndData()
    {
        var encoded = Encode(new CommandApdu(0x80, 0xE4, 0x00, 0x00, Hex("4F05A000000003")));

        Assert.Equal(Hex("80E40000074F05A000000003"), encoded);
    }

    [Fact]
    public void Encode_Case4_AppendsLcDataAndLe()
    {
        // SELECT of the OmniCard applet AID, mirroring the hand-built APDU in CardReaderService.
        var aid = Hex("F04F4D4E49430101");
        var encoded = Encode(new CommandApdu(0x00, 0xA4, 0x04, 0x00, aid, le: 0));

        Assert.Equal(Hex("00A4040008F04F4D4E4943010100"), encoded);
    }

    [Fact]
    public void GetEncodedLength_MatchesActualEncoding()
    {
        var apdu = new CommandApdu(0x80, 0xE8, 0x00, 0x01, Hex("C48201AA"), le: 0);

        Assert.Equal(Encode(apdu).Length, apdu.GetEncodedLength());
    }

    [Fact]
    public void Encode_DataOver255Bytes_Throws()
    {
        static void Act()
        {
            Span<byte> buffer = stackalloc byte[512];
            new CommandApdu(0x80, 0xE8, 0x00, 0x00, new byte[256]).Encode(buffer);
        }

        var ex = Record.Exception(Act);
        Assert.IsType<GpException>(ex);
    }

    [Fact]
    public void Encode_BufferTooSmall_Throws()
    {
        static void Act()
        {
            Span<byte> buffer = stackalloc byte[4];
            new CommandApdu(0x00, 0xA4, 0x04, 0x00, le: 0).Encode(buffer);
        }

        var ex = Record.Exception(Act);
        Assert.IsType<GpException>(ex);
    }

    [Fact]
    public void Encode_LeOutOfRange_Throws()
    {
        static void Act()
        {
            Span<byte> buffer = stackalloc byte[8];
            new CommandApdu(0x00, 0xA4, 0x04, 0x00, le: 256).Encode(buffer);
        }

        var ex = Record.Exception(Act);
        Assert.IsType<GpException>(ex);
    }
}
