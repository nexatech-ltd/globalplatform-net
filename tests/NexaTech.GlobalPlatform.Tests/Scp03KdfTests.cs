using NexaTech.GlobalPlatform.Scp03;

namespace NexaTech.GlobalPlatform.Tests;

public class Scp03KdfTests
{
    // SCP03 transcript constants published by Samsung OpenSCP-Java (Apache-2.0),
    // src/test/java/com/samsung/openscp/testdata @ b9876fc3. The cryptograms are KDF outputs,
    // so they pin our two-level derivation (static MAC → S-MAC → cryptogram) end to end.
    private const string MacKeyAes128 = "F4932BA02FFC3098D172790099D28382";
    private const string MacKeyAes256 = "F4932BA02FFC3098D172790099D2838236F2E61068D56F4401CC0374C25AF8CB";
    private const string HostChallenge = "06F85B77251BF794";
    private const string CardChallenge = "9CE033FA78E6B10D";

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static byte[] Context() => Hex(HostChallenge + CardChallenge);

    [Theory]
    [InlineData(MacKeyAes128, "DC2DBE8974C8B0DE", "B08D6CE26B6CB3CC")]
    [InlineData(MacKeyAes256, "8AFA7267CB63740E", "50E003735F922282")]
    public void Derive_SessionMacThenCryptograms_MatchSamsungTranscripts(
        string macKey, string expectedCardCryptogram, string expectedHostCryptogram)
    {
        // S-MAC = KDF(MAC, DDC=06, L=key bits, host ‖ card). For AES-256 this takes two
        // PRF iterations, so the counter loop is covered as well.
        var staticMac = Hex(macKey);
        using var staticPrf = new CmacPrf(staticMac);
        var sessionMac = new byte[staticMac.Length];
        Scp03Kdf.Derive(staticPrf, Scp03Kdf.DdcSMac, Context(), sessionMac);

        using var sessionPrf = new CmacPrf(sessionMac);
        var cardCryptogram = new byte[8];
        Scp03Kdf.Derive(sessionPrf, Scp03Kdf.DdcCardCryptogram, Context(), cardCryptogram);
        var hostCryptogram = new byte[8];
        Scp03Kdf.Derive(sessionPrf, Scp03Kdf.DdcHostCryptogram, Context(), hostCryptogram);

        Assert.Equal(Hex(expectedCardCryptogram), cardCryptogram);
        Assert.Equal(Hex(expectedHostCryptogram), hostCryptogram);
    }

    [Fact]
    public void Derive_UsesAmendmentDDerivationDataLayout()
    {
        // Pin the exact bytes: 11 zeros ‖ DDC ‖ 0x00 ‖ L (bits, BE) ‖ i ‖ context.
        var context = Context();
        using var prf = new CmacPrf(Hex("2B7E151628AED2A6ABF7158809CF4F3C"));

        var viaKdf = new byte[16];
        Scp03Kdf.Derive(prf, Scp03Kdf.DdcSEnc, context, viaKdf);

        var expected = new byte[16];
        prf.Compute(Hex("00000000000000000000" + "00" + "04" + "00" + "0080" + "01"), context, expected);

        Assert.Equal(expected, viaKdf);
    }

    [Fact]
    public void Derive_8ByteOutput_EncodesLAs0040()
    {
        var context = Context();
        using var prf = new CmacPrf(Hex("2B7E151628AED2A6ABF7158809CF4F3C"));

        var viaKdf = new byte[8];
        Scp03Kdf.Derive(prf, Scp03Kdf.DdcCardCryptogram, context, viaKdf);

        var block = new byte[16];
        prf.Compute(Hex("00000000000000000000" + "00" + "00" + "00" + "0040" + "01"), context, block);

        Assert.Equal(block.AsSpan(0, 8).ToArray(), viaKdf);
    }

    [Fact]
    public void DeriveRaw_MultiBlockOutput_IteratesCounterBetweenFixedParts()
    {
        using var prf = new CmacPrf(Hex("2B7E151628AED2A6ABF7158809CF4F3C"));
        byte[] before = [0xA1, 0xA2, 0xA3];
        byte[] after = [0xB1, 0xB2];

        var output = new byte[24];
        Scp03Kdf.DeriveRaw(prf, before, after, output);

        var block1 = new byte[16];
        prf.Compute([0xA1, 0xA2, 0xA3, 0x01, 0xB1, 0xB2], block1);
        var block2 = new byte[16];
        prf.Compute([0xA1, 0xA2, 0xA3, 0x02, 0xB1, 0xB2], block2);

        Assert.Equal(block1, output[..16]);
        Assert.Equal(block2.AsSpan(0, 8).ToArray(), output[16..]);
    }
}
