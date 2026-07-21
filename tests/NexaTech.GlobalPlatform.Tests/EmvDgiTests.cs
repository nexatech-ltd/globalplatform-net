using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Emv;

namespace NexaTech.GlobalPlatform.Tests;

public class EmvDgiTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Theory]
    [InlineData(0, "00")]
    [InlineData(254, "FE")]
    [InlineData(255, "FF00FF")]
    [InlineData(300, "FF012C")]
    public void DgiData_Length_Encoding(int len, string expected)
    {
        Assert.Equal(Hex(expected), DgiData.Length(len));
    }

    [Fact]
    public void DgiData_Parse_ReadsTagValueAndAppliesOracle()
    {
        var lines = new[] { "# comment", "DGI8002=0102030405", "", "DGI9000=AABB" };
        var entries = DgiData.Parse(lines, tag => tag[0] == 0x80
            ? DgiData.EncryptionType.Padding
            : DgiData.EncryptionType.Plaintext);

        Assert.Equal(2, entries.Count);
        Assert.Equal(Hex("8002"), entries[0].Tag);
        Assert.Equal(Hex("0102030405"), entries[0].Value);
        Assert.Equal(DgiData.EncryptionType.Padding, entries[0].Type);
        Assert.Equal(DgiData.EncryptionType.Plaintext, entries[1].Type);
    }

    [Fact]
    public void DgiData_Parse_InvalidLine_Throws()
    {
        Assert.IsType<GpException>(Record.Exception(() =>
            DgiData.Parse(["NOTADGI=00"], _ => DgiData.EncryptionType.Plaintext)));
    }

    [Fact]
    public void DgiData_Equality_ByContent()
    {
        var a = new DgiData(Hex("8002"), Hex("0102"), DgiData.EncryptionType.Plaintext);
        var b = new DgiData(Hex("8002"), Hex("0102"), DgiData.EncryptionType.Plaintext);
        Assert.Equal(a, b);
    }

    [Fact]
    public void Dgi_Parse_SplitsBlobByByteRanges()
    {
        var pan = new NamedUnit("PAN");
        var expiry = new NamedUnit("Expiry");
        var dgi = Dgi.Of(0x8002, "test",
            Dgi.With(pan, ByteRangeLocation.At(0, 4)),
            Dgi.With(expiry, ByteRangeLocation.At(4)));

        var parsed = Dgi.Parse(dgi, Hex("11223344AABB"));

        Assert.Equal(Hex("11223344"), parsed[pan]);
        Assert.Equal(Hex("AABB"), parsed[expiry]);
        Assert.Equal("DGI8002", dgi.Name);
    }

    private sealed record NamedUnit(string Id) : Emv.Data.IDataUnit;
}
