using NexaTech.GlobalPlatform;

namespace NexaTech.GlobalPlatform.Tests;

public class GpDataTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    // Ported from GlobalPlatformPro TestParseTags.testCardCapabilities.
    [Fact]
    public void ParseSignatures_OneByte_FindsFiveCiphers()
    {
        Assert.Equal(5, GpData.ParseSignatures(Hex("3B")).Count);
    }

    // Ported from TestParseTags.testLFDBH.
    [Fact]
    public void LfdbhFromBytes_ParsesTwoAlgorithms()
    {
        var hashes = GpData.LfdbhFromBytes(Hex("0102"));
        Assert.Equal([GpData.Lfdbh.Sha1, GpData.Lfdbh.Sha256], hashes);
    }

    [Fact]
    public void LfdbhFromBytes_InvalidValue_Throws()
    {
        Assert.IsType<GpDataException>(Record.Exception(() => GpData.LfdbhFromBytes(Hex("FF"))));
    }

    [Fact]
    public void Sw2Str_KnownAndUnknown()
    {
        Assert.Contains("Referenced data not found", GpData.Sw2Str(0x6A88));
        Assert.Equal("0x1234", GpData.Sw2Str(0x1234));
    }
}
