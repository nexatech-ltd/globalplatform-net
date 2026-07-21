using NexaTech.GlobalPlatform;

namespace NexaTech.GlobalPlatform.Tests;

public class CplcTests
{
    // Real CPLC captured from a FEITIAN A40CR (same value used in ApduParserTests), with tag/length.
    private const string A40crCplc =
        "9F7F2A4090779486AA1222000105581204B005091B4090609786AA609786AA6097000000000000000000000000";

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void FromBytes_StripsTagAndSplitsFields()
    {
        var cplc = Cplc.FromBytes(Hex(A40crCplc));

        Assert.Equal("4090", Convert.ToHexString(cplc.Get(Cplc.Field.IcFabricator)));
        Assert.Equal("7794", Convert.ToHexString(cplc.Get(Cplc.Field.IcType)));
        Assert.Equal("1204B005", Convert.ToHexString(cplc.Get(Cplc.Field.IcSerialNumber)));
    }

    [Fact]
    public void FromBytes_TooShort_Throws()
    {
        Assert.IsType<GpDataException>(Record.Exception(() => Cplc.FromBytes(Hex("9F7F04AABBCCDD"))));
    }

    // Ported from GlobalPlatformPro TestParseTags.testCPLCDateParse.
    [Fact]
    public void ToRelativeDate_ResolvesDecadeRelativeToNow()
    {
        var b = Hex("1210"); // Day 210 of year 20?1
        Assert.Equal(new DateOnly(2021, 7, 29), Cplc.ToRelativeDate(b, new DateOnly(2021, 7, 30)));
        Assert.Equal(new DateOnly(2021, 7, 29), Cplc.ToRelativeDate(b, new DateOnly(2021, 7, 29)));
        Assert.Equal(new DateOnly(2011, 7, 29), Cplc.ToRelativeDate(b, new DateOnly(2021, 7, 28)));
    }

    [Fact]
    public void ToRelativeDate_ZeroesAreNotADate()
    {
        Assert.Null(Cplc.ToRelativeDate(Hex("0000"), new DateOnly(2026, 1, 1)));
        Assert.Null(Cplc.ToRelativeDate(Hex("FFFF"), new DateOnly(2026, 1, 1)));
    }

    // Ported from TestParseTags.testCPLCDateParseInvalid.
    [Fact]
    public void ToRelativeDate_InvalidDayOfYear_ReturnsNull()
    {
        Assert.Null(Cplc.ToRelativeDate(Hex("1410"), new DateOnly(2026, 1, 1)));
    }

    [Fact]
    public void DateToBytes_RoundTrips()
    {
        var now = new DateOnly(2026, 3, 15);
        Assert.Equal(now, Cplc.ToRelativeDate(Cplc.DateToBytes(now), now));
    }
}
