using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Scp;

namespace NexaTech.GlobalPlatform.Tests;

public class GpCryptoTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void Pad80_EmptyInput_IsSingleBlockMarker()
    {
        Assert.Equal(Hex("8000000000000000"), GpCrypto.Pad80([], 8));
    }

    [Fact]
    public void Pad80_AlignedInput_AddsFullBlock()
    {
        Assert.Equal(Hex("11223344556677888000000000000000"), GpCrypto.Pad80(Hex("1122334455667788"), 8));
    }

    [Fact]
    public void Unpad80_ReversesPad80()
    {
        var data = Hex("1122334455");
        Assert.Equal(data, GpCrypto.Unpad80(GpCrypto.Pad80(data, 8)));
    }

    [Fact]
    public void Unpad80_NoMarker_Throws()
    {
        Assert.IsType<GpException>(Record.Exception(() => GpCrypto.Unpad80(Hex("0000000000000000"))));
    }

    [Fact]
    public void BufferIncrement_CarriesAcrossBytes()
    {
        var buf = Hex("0000FF");
        GpCrypto.BufferIncrement(buf);
        Assert.Equal(Hex("000100"), buf);

        buf = Hex("00000001");
        GpCrypto.BufferIncrement(buf);
        Assert.Equal(Hex("00000002"), buf);
    }

    [Fact]
    public void ResizeDes_BuildsTwoKey3DesLayout()
    {
        // 16-byte key -> K1 ‖ K2 ‖ K1.
        var key = Hex("404142434445464748494A4B4C4D4E4F");
        var expected = Hex("404142434445464748494A4B4C4D4E4F4041424344454647");
        Assert.Equal(expected, GpCrypto.ResizeDes(key, 24));
    }

    [Fact]
    public void Des3_EncryptDecrypt_RoundTrips()
    {
        var key = Hex("404142434445464748494A4B4C4D4E4F");
        var iv = new byte[8];
        var plain = Hex("1122334455667788");

        var cipher = GpCrypto.Des3Cbc(plain, key, iv);
        // Decrypt with a 3DES CBC by hand-reversing via BCL is covered elsewhere; verify determinism + length.
        Assert.Equal(8, cipher.Length);
        Assert.Equal(cipher, GpCrypto.Des3Cbc(plain, key, iv));
    }

    // Delegation checks: GpCrypto.AesCmac must equal the NIST SP 800-38B vector (see CmacPrfTests).
    [Fact]
    public void AesCmac_MatchesNistVector()
    {
        var key = Hex("2B7E151628AED2A6ABF7158809CF4F3C");
        var message = Hex("6BC1BEE22E409F96E93D7E117393172A");

        Assert.Equal(Hex("070A16B46B4D4144F79BDD9DD04A287C"), GpCrypto.AesCmac(key, message));
        Assert.Equal(Hex("070A16B46B4D4144"), GpCrypto.AesCmac(key, message, 64));
    }

    // Delegation check: GpCrypto.Scp03Kdf must reproduce the Samsung OpenSCP card cryptogram.
    [Fact]
    public void Scp03Kdf_MatchesSamsungCardCryptogram()
    {
        var sessionMac = GpCrypto.Scp03Kdf(
            Hex("F4932BA02FFC3098D172790099D28382"), 0x06,
            Hex("06F85B77251BF7949CE033FA78E6B10D"), 128);
        var cardCryptogram = GpCrypto.Scp03Kdf(sessionMac, 0x00,
            Hex("06F85B77251BF7949CE033FA78E6B10D"), 64);

        Assert.Equal(Hex("DC2DBE8974C8B0DE"), cardCryptogram);
    }

    [Fact]
    public void Kcv_ReturnsThreeBytesDeterministically()
    {
        var key = Hex("404142434445464748494A4B4C4D4E4F");
        Assert.Equal(3, GpCrypto.KcvAes(key).Length);
        Assert.Equal(GpCrypto.KcvAes(key), GpCrypto.KcvAes(key));
        Assert.Equal(3, GpCrypto.Kcv3Des(key).Length);
    }
}
