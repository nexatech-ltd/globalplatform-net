using NexaTech.GlobalPlatform.Scp;

namespace NexaTech.GlobalPlatform.Tests;

// SCP02 golden vectors need a full recorded session (deferred with the handshake); these pin the
// structural invariants of the C-MAC wrapping and are deterministic.
public class Scp02WrapperTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static readonly byte[] SessionEnc = Hex("404142434445464748494A4B4C4D4E4F");
    private static readonly byte[] SessionMac = Hex("404142434445464748494A4B4C4D4E4F");

    [Fact]
    public void Wrap_MacOnly_SetsClaBitAndAppendsEightByteMac()
    {
        var wrapper = new Scp02Wrapper(SessionEnc, SessionMac, null, blockSize: 255);
        wrapper.SetSecurityLevel(ApduMode.Mac);

        // DELETE applet: 80 E4 00 80 08 4F06AABBCCDDEEFF
        var wrapped = wrapper.Wrap(Hex("80E4008008 4F06AABBCCDDEEFF".Replace(" ", "")));

        Assert.Equal(0x84, wrapped[0]);       // CLA |= 0x04
        Assert.Equal(0x10, wrapped[4]);       // Lc grew by 8 (8 data + 8 MAC)
        Assert.Equal(8 + 8, wrapped.Length - 5);
    }

    [Fact]
    public void Wrap_IsDeterministicForSameSession()
    {
        static Scp02Wrapper Fresh()
        {
            var w = new Scp02Wrapper(SessionEnc, SessionMac, null, 255);
            w.SetSecurityLevel(ApduMode.Mac);
            return w;
        }

        var a = Fresh().Wrap(Hex("80E4008008 4F06AABBCCDDEEFF".Replace(" ", "")));
        var b = Fresh().Wrap(Hex("80E4008008 4F06AABBCCDDEEFF".Replace(" ", "")));
        Assert.Equal(a, b);
    }

    [Fact]
    public void Wrap_EncMode_PadsAndEncryptsData()
    {
        var wrapper = new Scp02Wrapper(SessionEnc, SessionMac, null, 255);
        wrapper.SetSecurityLevel(ApduMode.Mac | ApduMode.Enc);

        // 2-byte data -> pad80 to 8 -> 3DES block; +8 MAC => Lc = 8 + 8 = 16.
        var wrapped = wrapper.Wrap(Hex("80F22000024F00"));

        Assert.Equal(0x84, wrapped[0]);
        Assert.Equal(0x10, wrapped[4]);
    }

    [Fact]
    public void Wrap_ClearMode_ReturnsCommandUnchanged()
    {
        var wrapper = new Scp02Wrapper(SessionEnc, SessionMac, null, 255);
        wrapper.SetSecurityLevel(ApduMode.Clr);

        var command = Hex("80F22000024F00");
        Assert.Equal(command, wrapper.Wrap(command));
    }
}
