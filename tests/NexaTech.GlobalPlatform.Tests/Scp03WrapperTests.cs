using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Scp;

namespace NexaTech.GlobalPlatform.Tests;

// End-to-end SCP03 (S8, security level 0x33) against the Samsung OpenSCP-Java transcript
// (Apache-2.0), AES-128. Derives session keys, then reproduces the wrapped EXTERNAL AUTHENTICATE
// and LIST PACKAGES command byte-exact, and unwraps the response.
public class Scp03WrapperTests
{
    private const string StaticEnc = "1D72CD9283FD55162722C6BEAA4DC187";
    private const string StaticMac = "F4932BA02FFC3098D172790099D28382";
    private const string Context = "06F85B77251BF7949CE033FA78E6B10D"; // host ‖ card challenge

    private const string ExtAuthCapdu = "8482330010B08D6CE26B6CB3CCB411CF0296EB7B1D";
    private const string ListPackagesCapdu = "84F22000185230BA64388B4A40E0B4DA5CC1DF51C285E4020D99D5AED1";
    private const string ListPackagesRapdu =
        "BD3292BFB1A23C4478E37292BA1EDF438770CE472FB7611FBDBD1C981A27FA4780A81A95D93C05F9C4C" +
        "94839DED0363CFEA57CE2ECFB572B26F3474DAEEBBABC202942381F9755F59000";
    private const string ListPackagesPlain =
        "08A00000015141434C010010A00000022020030101010000000000060100" +
        "10A0000002202003010101000000000011010005A0000002480100";

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static Scp03Wrapper OpenChannel()
    {
        var sEnc = GpCrypto.Scp03Kdf(Hex(StaticEnc), 0x04, Hex(Context), 128);
        var sMac = GpCrypto.Scp03Kdf(Hex(StaticMac), 0x06, Hex(Context), 128);
        var sRmac = GpCrypto.Scp03Kdf(Hex(StaticMac), 0x07, Hex(Context), 128);
        var wrapper = new Scp03Wrapper(sEnc, sMac, sRmac, blockSize: 255, s16: false);

        // EXTERNAL AUTHENTICATE goes through the wrapper in MAC-only mode and seeds the chaining value.
        var hostCryptogram = GpCrypto.Scp03Kdf(sMac, 0x01, Hex(Context), 64);
        var extAuth = ApduCodec.EncodeCommand(0x84, 0x82, 0x33, 0x00, hostCryptogram, 0);
        var wrappedExtAuth = wrapper.Wrap(extAuth);
        Assert.Equal(Hex(ExtAuthCapdu), wrappedExtAuth);

        // Raise to the negotiated level for subsequent commands.
        wrapper.SetSecurityLevel(ApduMode.Mac | ApduMode.Enc | ApduMode.Rmac | ApduMode.Renc);
        return wrapper;
    }

    [Fact]
    public void Wrap_ListPackages_MatchesSamsungTranscript()
    {
        var wrapper = OpenChannel();

        var listPackages = ApduCodec.EncodeCommand(0x80, 0xF2, 0x20, 0x00, Hex("4F00"), 0);
        Assert.Equal(Hex(ListPackagesCapdu), wrapper.Wrap(listPackages));
    }

    [Fact]
    public void Unwrap_ListPackagesResponse_RecoversPlainData()
    {
        var wrapper = OpenChannel();
        wrapper.Wrap(ApduCodec.EncodeCommand(0x80, 0xF2, 0x20, 0x00, Hex("4F00"), 0));

        var unwrapped = wrapper.Unwrap(Hex(ListPackagesRapdu));
        Assert.Equal(Hex(ListPackagesPlain + "9000"), unwrapped);
    }

    [Fact]
    public void Unwrap_TamperedRmac_Throws()
    {
        var wrapper = OpenChannel();
        wrapper.Wrap(ApduCodec.EncodeCommand(0x80, 0xF2, 0x20, 0x00, Hex("4F00"), 0));

        var tampered = Hex(ListPackagesRapdu);
        tampered[10] ^= 0xFF;
        Assert.IsType<GpException>(Record.Exception(() => wrapper.Unwrap(tampered)));
    }
}
