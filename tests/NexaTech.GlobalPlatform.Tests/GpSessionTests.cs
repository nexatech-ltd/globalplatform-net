using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Data;
using NexaTech.GlobalPlatform.Scp;

namespace NexaTech.GlobalPlatform.Tests;

public class GpSessionTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    // A scripted card: each transmit must match the expected command and returns the paired response.
    private sealed class ScriptedCard(params (string Command, string Response)[] script)
    {
        private int _index;
        public bool Finished => _index == script.Length;

        public int Transmit(ReadOnlySpan<byte> command, Span<byte> response)
        {
            Assert.True(_index < script.Length, "Unexpected extra command");
            var expected = Convert.FromHexString(script[_index].Command);
            Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(command));
            var resp = Convert.FromHexString(script[_index].Response);
            resp.CopyTo(response);
            _index++;
            return resp.Length;
        }
    }

    // Full SCP03 (S8, level 0x33) session over the Samsung OpenSCP transcript, driven through GpSession.
    [Fact]
    public void OpenSecureChannel_And_Transmit_MatchSamsungTranscript()
    {
        var card = new ScriptedCard(
            ("805030000806F85B77251BF79400",
             "A1A012430585513120853003709CE033FA78E6B10DDC2DBE8974C8B0DE00082A9000"),
            ("8482330010B08D6CE26B6CB3CCB411CF0296EB7B1D", "9000"),
            ("84F22000185230BA64388B4A40E0B4DA5CC1DF51C285E4020D99D5AED1",
             "BD3292BFB1A23C4478E37292BA1EDF438770CE472FB7611FBDBD1C981A27FA4780A81A95D93C05F9C4C" +
             "94839DED0363CFEA57CE2ECFB572B26F3474DAEEBBABC202942381F9755F59000"));

        var keys = PlaintextKeys.FromKeys(
            Hex("1D72CD9283FD55162722C6BEAA4DC187"),
            Hex("F4932BA02FFC3098D172790099D28382"),
            Hex("B4BDC610C3F6793708FF1132E2C5BF60"));
        keys.Version = 0x30; // Samsung fixture uses key version 0x30
        var session = new GpSession(card.Transmit, new Aid("A000000003000000"));

        session.OpenSecureChannel(keys, null, Hex("06F85B77251BF794"),
            ApduMode.Mac | ApduMode.Enc | ApduMode.Rmac | ApduMode.Renc);

        Assert.Equal(ScpVersion.Scp03, session.Channel.Scp);

        // A GET STATUS for packages, wrapped and unwrapped through the open channel.
        var plain = session.Transmit(ApduCodec.EncodeCommand(0x80, 0xF2, 0x20, 0x00, Hex("4F00"), 0));
        var expectedPlain =
            "08A00000015141434C010010A00000022020030101010000000000060100" +
            "10A0000002202003010101000000000011010005A00000024801009000";
        Assert.Equal(expectedPlain, Convert.ToHexString(ResponseApdu.Parse(plain).Data) + "9000");
        Assert.True(card.Finished);
    }

    [Fact]
    public void OpenSecureChannel_WrongKey_ThrowsBeforeExternalAuthenticate()
    {
        // Only INITIALIZE UPDATE is scripted; a wrong key must fail at card-cryptogram verification.
        var card = new ScriptedCard(
            ("805030000806F85B77251BF79400",
             "A1A012430585513120853003709CE033FA78E6B10DDC2DBE8974C8B0DE00082A9000"));
        var wrongKeys = PlaintextKeys.FromMasterKey(Hex("404142434445464748494A4B4C4D4E4F"));
        wrongKeys.Version = 0x30;
        var session = new GpSession(card.Transmit, new Aid("A000000003000000"));

        var ex = Record.Exception(() =>
            session.OpenSecureChannel(wrongKeys, null, Hex("06F85B77251BF794"), ApduMode.Mac));
        Assert.IsType<GpException>(ex);
    }

    // Byte-exact command data builders vs PROVISIONING_VIA_PRINTER.md.
    [Fact]
    public void BuildDeleteData_MatchesSpec()
    {
        Assert.Equal(Hex("4F08F04F4D4E49430101"), GpSession.BuildDeleteData(new Aid("F04F4D4E49430101")));
    }

    [Fact]
    public void BuildInstallLoadData_MatchesSpec()
    {
        var data = GpSession.BuildInstallLoadData(
            new Aid("F04F4D4E494301"), new Aid("A000000003000000"), []);
        // len‖pkg, len‖ISD, len‖hash(empty), params-len(0)
        Assert.Equal(Hex("07F04F4D4E49430108A00000000300000000 00".Replace(" ", "")), data);
    }

    [Fact]
    public void BuildInstallData_EmptyParams_AppendsC900()
    {
        var data = GpSession.BuildInstallData(
            new Aid("F04F4D4E494301"), new Aid("F04F4D4E49430101"), new Aid("F04F4D4E49430101"),
            [], null);
        // …‖ privileges(00 00 00) ‖ paramsLen(02) ‖ C9 00
        Assert.EndsWith("03000000" + "02" + "C900", Convert.ToHexString(data));
    }
}
