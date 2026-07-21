using NexaTech.GlobalPlatform;

namespace NexaTech.GlobalPlatform.Tests;

// Ported from GlobalPlatformPro TestGPKeyInfo.
public class GpKeyInfoTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void ParseTemplate_RsaKeyTemplate_FindsFiveKeys()
    {
        var t = Hex("E020C00401018820C00402018820C00403018820C0060170A180A003C00401718010");

        Assert.Equal(5, GpKeyInfo.ParseTemplate(t).Count);
    }

    [Fact]
    public void ParseTemplate_ExtendedRsaKeyTemplate_FindsFourKeys()
    {
        var t = Hex("E021C00401018010C00402018010C00403018010C00D0173FFA10080A0000301840100");

        Assert.Equal(4, GpKeyInfo.ParseTemplate(t).Count);
    }

    [Fact]
    public void ParseTemplate_ExtendedKeyTypeTemplateWithZeroLengths_FindsFourteenKeys()
    {
        var t = Hex(
            "E081B0C00A0120FF80001001000100C00A0220FF80001001000100C00A0320FF80001001000100" +
            "C00A0101FF80001001000100C00A0201FF80001001000100C00A0301FF80001001000100" +
            "C00A0102FF88001001000100C00E0202FF880010FF10000101000100C00A0302FF88001001000100" +
            "C00A0103FF88001001000100C00E0203FF880010FF10000101000100C00A0303FF88001001000100" +
            "C00A1403FF85001001000100C00A1503FF88001001000100");

        Assert.Equal(14, GpKeyInfo.ParseTemplate(t).Count);
    }

    [Fact]
    public void ParseTemplate_SymmetricAesKey_ReportsTypeAndLength()
    {
        // Single AES-256 key: E0 { C0 [id=01 ver=01 type=88(AES) len=20(32)] }
        var keys = GpKeyInfo.ParseTemplate(Hex("E006C0040101 8820".Replace(" ", "")));

        var key = Assert.Single(keys);
        Assert.Equal(GpKeyType.Aes, key.Type);
        Assert.Equal(32, key.Length);
        Assert.Equal(1, key.Id);
        Assert.Equal(1, key.Version);
    }
}
