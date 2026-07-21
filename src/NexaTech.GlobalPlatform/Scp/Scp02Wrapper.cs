// Ported from pro.javacard.gp.SCP02Wrapper — © 2015-2018 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Scp;

// SCP02 variant 0x55: C-MAC on the modified APDU, ICV starts at zero, ICV encryption on.
internal sealed class Scp02Wrapper : SecureChannelWrapper
{
    private byte[]? _icv;
    private byte[] _ricv = new byte[8];
    private readonly bool _icvEnc = true;
    private readonly bool _macModifiedApdu = true;

    public Scp02Wrapper(byte[] enc, byte[] mac, byte[]? rmac, int blockSize)
        : base(enc, mac, rmac, blockSize)
    {
    }

    private static byte SetBits(int b, byte mask) => (byte)((b | mask) & 0xFF);
    private static byte ClearBits(int b, byte mask) => (byte)((b & ~mask) & 0xFF);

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
            if (_icv is null)
            {
                _icv = new byte[8];
            }
            else if (_icvEnc)
            {
                _icv = GpCrypto.DesEcb(_icv, MacKey);
            }

            if (_macModifiedApdu)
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

            _icv = GpCrypto.MacDes3Des(MacKey, t.ToArray(), _icv);
            newData = cmd.Data;
        }

        if (Enc && cmd.Data.Length > 0)
        {
            var padded = GpCrypto.Pad80(cmd.Data, 8);
            newLc += padded.Length - cmd.Data.Length;
            newData = GpCrypto.Des3Cbc(padded, EncKey, new byte[8]);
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

    public override byte[] Unwrap(ReadOnlySpan<byte> response)
    {
        if (!Rmac)
        {
            return response.ToArray();
        }
        var (data, sw1, sw2) = SplitResponse(response);
        if (data.Length < 8)
        {
            throw new GpException("Wrong response length (too short).");
        }
        var respLen = data.Length - 8;

        using var rmacInput = new MemoryStream();
        rmacInput.WriteByte((byte)respLen);
        rmacInput.Write(data, 0, respLen);
        rmacInput.WriteByte(sw1);
        rmacInput.WriteByte(sw2);

        _ricv = GpCrypto.MacDes3Des(RmacKey!, GpCrypto.Pad80(rmacInput.ToArray(), 8), _ricv);

        var actualMac = data.AsSpan(respLen);
        if (!_ricv.AsSpan().SequenceEqual(actualMac))
        {
            throw new GpException("RMAC invalid.");
        }
        return GpUtils.Concatenate(data.AsSpan(0, respLen).ToArray(), [sw1, sw2]);
    }
}
