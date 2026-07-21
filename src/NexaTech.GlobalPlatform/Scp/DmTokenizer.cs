// Ported from pro.javacard.gp.DMTokenizer — © 2020 Martin Paljak, LGPL-3.0-or-later.
// (Initial implementation by Gregor Johannson.)
using System.Security.Cryptography;

namespace NexaTech.GlobalPlatform.Scp;

/// <summary>
/// Adds a Delegated Management token to INSTALL/LOAD/DELETE commands. The default
/// <see cref="None"/> tokenizer still appends the mandatory zero token-length field.
/// </summary>
public abstract class DmTokenizer
{
    private const int InsDelete = 0xE4;

    protected abstract byte[] GetToken(ParsedCommand apdu);
    protected abstract bool CanTokenize(ParsedCommand apdu);

    public byte[] Tokenize(ReadOnlySpan<byte> command)
    {
        var apdu = ApduCodec.ParseCommand(command);
        if (!CanTokenize(apdu))
        {
            throw new ArgumentException($"No DM token for INS 0x{apdu.Ins:X2}");
        }
        var token = GetToken(apdu);

        using var data = new MemoryStream();
        data.Write(apdu.Data);
        if (token.Length > 0)
        {
            if (apdu.Ins == InsDelete)
            {
                data.WriteByte(0x9E); // DELETE token tag
            }
            data.Write(GpUtils.EncodeLength(token.Length));
            data.Write(token);
        }
        else if (apdu.Ins != InsDelete)
        {
            data.WriteByte(0); // zero token length in the LV chain
        }
        return ApduCodec.EncodeCommand(apdu.Cla, apdu.Ins, apdu.P1, apdu.P2, data.ToArray(), 0);
    }

    /// <summary>Data-to-be-signed: P1 ‖ P2 ‖ Lc ‖ command data.</summary>
    protected static byte[] Dtbs(ParsedCommand apdu)
    {
        using var bo = new MemoryStream();
        bo.WriteByte((byte)apdu.P1);
        bo.WriteByte((byte)apdu.P2);
        bo.Write(GpUtils.EncodeLcLength(apdu.Data.Length, apdu.Ne));
        bo.Write(apdu.Data);
        return bo.ToArray();
    }

    public static DmTokenizer ForPrivateKey(RSA key) => new RsaTokenizer(key);
    public static DmTokenizer ForToken(byte[] token) => new StaticTokenizer(token);
    public static DmTokenizer None() => new NullTokenizer();

    private sealed class RsaTokenizer(RSA key) : DmTokenizer
    {
        protected override bool CanTokenize(ParsedCommand apdu) => true;
        protected override byte[] GetToken(ParsedCommand apdu) => GpCrypto.RsaSign(key, Dtbs(apdu));
    }

    private sealed class NullTokenizer : DmTokenizer
    {
        protected override bool CanTokenize(ParsedCommand apdu) => true;
        protected override byte[] GetToken(ParsedCommand apdu) => [];
    }

    private sealed class StaticTokenizer(byte[] token) : DmTokenizer
    {
        private bool _used;
        protected override bool CanTokenize(ParsedCommand apdu) => !_used;
        protected override byte[] GetToken(ParsedCommand apdu)
        {
            _used = true;
            return token;
        }
    }
}
