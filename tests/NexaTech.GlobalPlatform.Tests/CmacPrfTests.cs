using NexaTech.GlobalPlatform.Scp03;

namespace NexaTech.GlobalPlatform.Tests;

public class CmacPrfTests
{
    // NIST SP 800-38B Appendix D examples (AES-128 subset is also RFC 4493 §4).
    private const string Aes128Key = "2B7E151628AED2A6ABF7158809CF4F3C";
    private const string Aes256Key = "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4";
    private const string Msg64 =
        "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51" +
        "30C81C46A35CE411E5FBC1191A0A52EFF69F2445DF4F9B17AD2B417BE66C3710";

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Theory]
    [InlineData(Aes128Key, 0, "BB1D6929E95937287FA37D129B756746")]
    [InlineData(Aes128Key, 16, "070A16B46B4D4144F79BDD9DD04A287C")]
    [InlineData(Aes128Key, 40, "DFA66747DE9AE63030CA32611497C827")]
    [InlineData(Aes128Key, 64, "51F0BEBF7E3B9D92FC49741779363CFE")]
    [InlineData(Aes256Key, 0, "028962F61B7BF89EFC6B551F4667D983")]
    [InlineData(Aes256Key, 16, "28A7023F452E8F82BD4BF28D8C37C35C")]
    [InlineData(Aes256Key, 40, "AAF3D8F1DE5640C232F5B169B9C911E6")]
    [InlineData(Aes256Key, 64, "E1992190549F6ED5696A2C056C315410")]
    public void Compute_MatchesNistSp80038BVectors(string key, int messageLength, string expectedMac)
    {
        using var prf = new CmacPrf(Hex(key));
        var mac = new byte[16];

        prf.Compute(Hex(Msg64).AsSpan(0, messageLength), mac);

        Assert.Equal(Hex(expectedMac), mac);
    }

    [Fact]
    public void Compute_TwoSegmentOverload_EqualsSingleBuffer()
    {
        using var prf = new CmacPrf(Hex(Aes128Key));
        var message = Hex(Msg64);
        var combined = new byte[16];
        var split = new byte[16];

        prf.Compute(message, combined);
        prf.Compute(message.AsSpan(0, 16), message.AsSpan(16), split);

        Assert.Equal(combined, split);
    }

    [Fact]
    public void Verify_AcceptsTruncated8ByteMac()
    {
        using var prf = new CmacPrf(Hex(Aes128Key));

        // First 8 bytes of the 16-byte NIST vector — SCP03's S8 truncation.
        Assert.True(prf.Verify([], Hex(Msg64).AsSpan(0, 16), Hex("070A16B46B4D4144")));
    }

    [Fact]
    public void Verify_RejectsFlippedBit()
    {
        using var prf = new CmacPrf(Hex(Aes128Key));

        Assert.False(prf.Verify([], Hex(Msg64).AsSpan(0, 16), Hex("070A16B46B4D4145")));
    }

    [Fact]
    public void Constructor_RejectsNonAesKeySizes()
    {
        static void Act() => new CmacPrf(new byte[8]);

        Assert.IsType<ArgumentException>(Record.Exception(Act));
    }
}
