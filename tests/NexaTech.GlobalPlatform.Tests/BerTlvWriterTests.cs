using NexaTech.GlobalPlatform.Tlv;

namespace NexaTech.GlobalPlatform.Tests;

public class BerTlvWriterTests
{
    private const string SelectIsdFci =
        "6F5C8408A000000003000000A550734A06072A864886FC6B01600C060A2A864886FC6B02020101630906072A864886FC6B03" +
        "640B06092A864886FC6B040255650B06092B8510864864020103660C060A2B060104012A026E01029F6501FF";

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void WriteTlv_SingleByteTag_MatchesHandEncoding()
    {
        Span<byte> buffer = stackalloc byte[32];
        var writer = new BerTlvWriter(buffer);

        writer.WriteTlv(GpTags.ApplicationAid, Hex("A000000003000000"));

        Assert.Equal(Hex("8408A000000003000000"), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void WriteTlv_MultiByteTag_MatchesHandEncoding()
    {
        Span<byte> buffer = stackalloc byte[8];
        var writer = new BerTlvWriter(buffer);

        writer.WriteTlv(0x9F65, 0xFF);

        Assert.Equal(Hex("9F6501FF"), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void WriteEmpty_WritesTagWithZeroLength()
    {
        Span<byte> buffer = stackalloc byte[4];
        var writer = new BerTlvWriter(buffer);

        writer.WriteEmpty(GpTags.InstallParameters);

        Assert.Equal(Hex("C900"), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void WriteTlv_128ByteValue_UsesLongForm81()
    {
        Span<byte> buffer = stackalloc byte[160];
        var writer = new BerTlvWriter(buffer);
        var value = new byte[0x80];
        value.AsSpan().Fill(0xAB);

        writer.WriteTlv(GpTags.LoadFileDataBlock, value);

        Assert.Equal((byte[])[0xC4, 0x81, 0x80, .. value], writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void WriteTlv_300ByteValue_UsesLongForm82()
    {
        Span<byte> buffer = stackalloc byte[320];
        var writer = new BerTlvWriter(buffer);
        var value = new byte[300];

        writer.WriteTlv(GpTags.LoadFileDataBlock, value);

        Assert.Equal(0xC4, writer.WrittenSpan[0]);
        Assert.Equal(0x82, writer.WrittenSpan[1]);
        Assert.Equal(0x01, writer.WrittenSpan[2]);
        Assert.Equal(0x2C, writer.WrittenSpan[3]);
        Assert.Equal(304, writer.BytesWritten);
    }

    [Fact]
    public void NestedTemplates_RebuildRealA40crFciByteExact()
    {
        // Re-create the captured FEITIAN A40CR SELECT-ISD FCI from scratch — four nesting levels.
        Span<byte> buffer = stackalloc byte[128];
        var writer = new BerTlvWriter(buffer);

        writer.BeginConstructed(GpTags.FciTemplate);
        writer.WriteTlv(GpTags.ApplicationAid, Hex("A000000003000000"));
        writer.BeginConstructed(GpTags.ProprietaryData);
        writer.BeginConstructed(0x73);
        writer.WriteTlv(0x06, Hex("2A864886FC6B01"));
        writer.BeginConstructed(0x60);
        writer.WriteTlv(0x06, Hex("2A864886FC6B02020101"));
        writer.EndConstructed();
        writer.BeginConstructed(0x63);
        writer.WriteTlv(0x06, Hex("2A864886FC6B03"));
        writer.EndConstructed();
        writer.BeginConstructed(0x64);
        writer.WriteTlv(0x06, Hex("2A864886FC6B040255"));
        writer.EndConstructed();
        writer.BeginConstructed(0x65);
        writer.WriteTlv(0x06, Hex("2B8510864864020103"));
        writer.EndConstructed();
        writer.BeginConstructed(0x66);
        writer.WriteTlv(0x06, Hex("2B060104012A026E0102"));
        writer.EndConstructed();
        writer.EndConstructed(); // 73
        writer.WriteTlv(0x9F65, 0xFF);
        writer.EndConstructed(); // A5
        writer.EndConstructed(); // 6F

        Assert.Equal(Hex(SelectIsdFci), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void EndConstructed_ContentCrossing127Bytes_ShiftsToLongForm()
    {
        Span<byte> buffer = stackalloc byte[160];
        var writer = new BerTlvWriter(buffer);
        var payload = new byte[126];
        payload.AsSpan().Fill(0x5A);

        writer.BeginConstructed(0x73);
        writer.WriteTlv(GpTags.LoadFileDataBlock, payload); // 2 header + 126 = 128 content bytes
        writer.EndConstructed();

        Assert.Equal((byte[])[0x73, 0x81, 0x80, 0xC4, 0x7E, .. payload], writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void EndConstructed_NestedTemplatesBothCrossingBoundary_ShiftTwice()
    {
        Span<byte> buffer = stackalloc byte[256];
        var writer = new BerTlvWriter(buffer);
        var payload = new byte[130];

        writer.BeginConstructed(GpTags.FciTemplate);
        writer.BeginConstructed(GpTags.ProprietaryData);
        writer.WriteTlv(GpTags.LoadFileDataBlock, payload); // C4 81 82 + 130 = 133 bytes
        writer.EndConstructed();                            // A5 81 85
        writer.EndConstructed();                            // 6F 81 88

        var reader = new BerTlvReader(writer.WrittenSpan);
        var outer = reader.ReadNext();
        Assert.Equal(GpTags.FciTemplate, outer.Tag);
        Assert.True(outer.TryFindChild(GpTags.ProprietaryData, out var inner));
        Assert.True(inner.TryFindChild(GpTags.LoadFileDataBlock, out var block));
        Assert.Equal(130, block.Value.Length);
        Assert.Equal(0x81, writer.WrittenSpan[1]);
        Assert.Equal(0x88, writer.WrittenSpan[2]);
    }

    [Theory]
    [InlineData(0x84u, 8, 10)]      // 1 tag + 1 len + 8
    [InlineData(0x9F65u, 1, 4)]     // 2 tag + 1 len + 1
    [InlineData(0xC4u, 0x80, 131)]  // 1 tag + 2 len + 128
    [InlineData(0xC4u, 300, 304)]   // 1 tag + 3 len + 300
    public void MeasureTlv_MatchesActualEncoding(uint tag, int valueLength, int expected)
    {
        Assert.Equal(expected, BerTlvWriter.MeasureTlv(tag, valueLength));

        var writer = new BerTlvWriter(new byte[expected]);
        writer.WriteTlv(tag, new byte[valueLength]);
        Assert.Equal(expected, writer.BytesWritten);
    }

    [Fact]
    public void WriteTlv_BufferTooSmall_Throws()
    {
        static void Act()
        {
            Span<byte> buffer = stackalloc byte[4];
            new BerTlvWriter(buffer).WriteTlv(GpTags.ApplicationAid, new byte[8]);
        }

        Assert.IsType<TlvException>(Record.Exception(Act));
    }

    [Fact]
    public void EndConstructed_WithoutBegin_Throws()
    {
        static void Act()
        {
            Span<byte> buffer = stackalloc byte[8];
            new BerTlvWriter(buffer).EndConstructed();
        }

        Assert.IsType<TlvException>(Record.Exception(Act));
    }

    [Fact]
    public void BeginConstructed_DeeperThanEightLevels_Throws()
    {
        static void Act()
        {
            Span<byte> buffer = stackalloc byte[64];
            var writer = new BerTlvWriter(buffer);
            for (var i = 0; i < 9; i++)
            {
                writer.BeginConstructed(GpTags.ProprietaryData);
            }
        }

        Assert.IsType<TlvException>(Record.Exception(Act));
    }
}
