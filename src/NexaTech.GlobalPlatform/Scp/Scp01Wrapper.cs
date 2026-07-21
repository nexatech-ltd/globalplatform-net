// Ported from pro.javacard.gp.SCP01Wrapper — © 2009 W. Mostowski / F. Kooman (gpj),
// © 2015-2018 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Scp;

internal sealed class Scp01Wrapper : SecureChannelWrapper
{
    private byte[]? _icv;
    private const bool PreApdu = true;
    // GlobalPlatformPro's SCP01 path never encrypts the ICV (its 0x15 variant leaves icvEnc false),
    // so the ICV simply chains as the previous MAC value. Ported behaviour, not the nominal 0x15 spec.

    public Scp01Wrapper(byte[] enc, byte[] mac, int blockSize)
        : base(enc, mac, null, blockSize)
    {
    }

    private static byte SetBits(int b, byte mask) => (byte)((b | mask) & 0xFF);

    public override byte[] Wrap(ReadOnlySpan<byte> command)
    {
        var cmd = ApduCodec.ParseCommand(command);

        if (!Mac && !Enc)
        {
            return command.ToArray();
        }
        if (cmd.Data.Length > GetBlockSize())
        {
            throw new GpException("APDU too long for wrapping.");
        }

        var newCla = cmd.Cla;
        var newLc = cmd.Data.Length;
        var newData = cmd.Data;

        if (Mac)
        {
            _icv ??= new byte[8];

            if (PreApdu)
            {
                newCla = SetBits(newCla, 0x04);
                newLc += 8;
            }

            using var t = new MemoryStream();
            t.WriteByte((byte)newCla);
            t.WriteByte((byte)cmd.Ins);
            t.WriteByte((byte)cmd.P1);
            t.WriteByte((byte)cmd.P2);
            t.WriteByte((byte)newLc);
            t.Write(cmd.Data);

            _icv = GpCrypto.Mac3Des(t.ToArray(), MacKey, _icv);
            newData = cmd.Data;
        }

        if (Enc && cmd.Data.Length > 0)
        {
            using var t = new MemoryStream();
            t.WriteByte((byte)cmd.Data.Length);
            t.Write(cmd.Data);
            var body = t.ToArray();
            if (body.Length % 8 != 0)
            {
                body = GpCrypto.Pad80(body, 8);
            }
            newLc += body.Length - cmd.Data.Length;
            newData = GpCrypto.Des3Cbc(body, EncKey, new byte[8]);
        }

        using var outApdu = new MemoryStream();
        outApdu.WriteByte((byte)newCla);
        outApdu.WriteByte((byte)cmd.Ins);
        outApdu.WriteByte((byte)cmd.P1);
        outApdu.WriteByte((byte)cmd.P2);
        if (newLc > 0)
        {
            outApdu.WriteByte((byte)newLc);
            outApdu.Write(newData);
        }
        if (Mac)
        {
            outApdu.Write(_icv!);
        }
        if (cmd.Ne > 0)
        {
            outApdu.WriteByte((byte)(cmd.Ne == 256 ? 0 : cmd.Ne));
        }
        return outApdu.ToArray();
    }

    public override byte[] Unwrap(ReadOnlySpan<byte> response) => response.ToArray();
}
