using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Scp;

namespace NexaTech.GlobalPlatform.Tests;

public class ApduCodecTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void ParseCommand_Case1_HeaderOnly()
    {
        var c = ApduCodec.ParseCommand(Hex("80F28002"));
        Assert.Equal((0x80, 0xF2, 0x80, 0x02, 0, 0), (c.Cla, c.Ins, c.P1, c.P2, c.Data.Length, c.Ne));
    }

    [Fact]
    public void ParseCommand_Case2_LeOnly()
    {
        var c = ApduCodec.ParseCommand(Hex("00A4040000"));
        Assert.Empty(c.Data);
        Assert.Equal(256, c.Ne); // 0x00 -> 256
    }

    [Fact]
    public void ParseCommand_Case3_Data()
    {
        var c = ApduCodec.ParseCommand(Hex("80F22000024F00"));
        Assert.Equal(Hex("4F00"), c.Data);
        Assert.Equal(0, c.Ne);
    }

    [Fact]
    public void ParseCommand_Case4_DataAndLe()
    {
        var c = ApduCodec.ParseCommand(Hex("00A4040008F04F4D4E4943010100"));
        Assert.Equal(Hex("F04F4D4E49430101"), c.Data);
        Assert.Equal(256, c.Ne);
    }

    [Theory]
    [InlineData(0x80, 0xE4, 0x00, 0x80, "4F07A000000003", 0, "80E400 80 07 4F07A000000003")]
    [InlineData(0x00, 0xA4, 0x04, 0x00, "", 256, "00A4040000")]
    public void EncodeCommand_ShortForms(int cla, int ins, int p1, int p2, string data, int ne, string expected)
    {
        var encoded = ApduCodec.EncodeCommand(cla, ins, p1, p2, Hex(data), ne);
        Assert.Equal(Hex(expected.Replace(" ", "")), encoded);
    }

    [Fact]
    public void EncodeCommand_ExtendedWhenDataOver255()
    {
        var data = new byte[300];
        var encoded = ApduCodec.EncodeCommand(0x80, 0xE8, 0x00, 0x00, data, 0);
        Assert.Equal(0x00, encoded[4]);
        Assert.Equal(0x01, encoded[5]);
        Assert.Equal(0x2C, encoded[6]); // 300 = 0x012C
        Assert.Equal(4 + 3 + 300, encoded.Length);
    }

    [Fact]
    public void ParseCommand_ExtendedInput_Throws()
    {
        Assert.IsType<GpException>(Record.Exception(() => ApduCodec.ParseCommand(Hex("80E8000000012C"))));
    }
}
