// Ported from pro.javacard.gp.SCP03Wrapper — © 2015-2018 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Scp;

internal sealed class Scp03Wrapper(byte[] enc, byte[] mac, byte[]? rmac, int blockSize, bool s16)
    : SecureChannelWrapper(enc, mac, rmac, blockSize)
{
    private readonly byte[] _chainingValue = new byte[16];
    private readonly byte[] _encryptionCounter = new byte[16];
    private readonly bool _s16 = s16;

    public override byte[] Wrap(ReadOnlySpan<byte> command)
    {
        var maclen = _s16 ? 16 : 8;
        var cmd = ApduCodec.ParseCommand(command);
        var cla = cmd.Cla;
        var lc = cmd.Data.Length;
        var data = cmd.Data;

        if (Enc)
        {
            cla |= 0x04;
            // GP 2.2 AmdD §6.2.6: the counter increments for every C-APDU, even without a data segment.
            GpCrypto.BufferIncrement(_encryptionCounter);
            if (data.Length > 0)
            {
                var padded = GpCrypto.Pad80(data, 16);
                var iv = GpCrypto.AesCbc(_encryptionCounter, EncKey, new byte[16]);
                data = GpCrypto.AesCbc(padded, EncKey, iv);
                lc = data.Length;
            }
        }

        byte[]? cmdMac = null;
        if (Mac)
        {
            cla |= 0x04;
            lc += maclen;

            using var input = new MemoryStream();
            input.Write(_chainingValue);
            input.WriteByte((byte)cla);
            input.WriteByte((byte)cmd.Ins);
            input.WriteByte((byte)cmd.P1);
            input.WriteByte((byte)cmd.P2);
            input.Write(GpUtils.EncodeLcLength(lc, cmd.Ne));
            input.Write(data);

            var cmac = GpCrypto.AesCmac(MacKey, input.ToArray(), 128);
            cmac.CopyTo(_chainingValue, 0);
            cmdMac = cmac[..maclen];
        }

        var newData = cmdMac is null ? data : GpUtils.Concatenate(data, cmdMac);
        return ApduCodec.EncodeCommand(cla, cmd.Ins, cmd.P1, cmd.P2, newData, cmd.Ne);
    }

    public override byte[] Unwrap(ReadOnlySpan<byte> response)
    {
        var maclen = _s16 ? 16 : 8;
        var (data, sw1, sw2) = SplitResponse(response);

        if (Rmac)
        {
            if (data.Length < maclen)
            {
                // GP 2.2 AmdD §6.2.5: non-error R-APDUs must be MAC'ed; error statuses carry no MAC.
                var sw = (sw1 << 8) | sw2;
                if (sw == 0x9000 || sw1 == 0x62 || sw1 == 0x63)
                {
                    throw new GpException("Received R-APDU without authentication data in RMAC session.");
                }
                return response.ToArray();
            }
            var respLen = data.Length - maclen;
            var actualMac = data.AsSpan(respLen);

            using var input = new MemoryStream();
            input.Write(_chainingValue);
            input.Write(data, 0, respLen);
            input.WriteByte(sw1);
            input.WriteByte(sw2);

            var respMac = GpCrypto.AesCmac(RmacKey!, input.ToArray(), 128).AsSpan(0, maclen);
            if (!respMac.SequenceEqual(actualMac))
            {
                throw new GpException($"RMAC invalid: {Convert.ToHexString(actualMac)} vs {Convert.ToHexString(respMac)}");
            }
            data = data.AsSpan(0, respLen).ToArray();
        }

        if (Renc && data.Length > 0)
        {
            var responseCounter = (byte[])_encryptionCounter.Clone();
            responseCounter[0] = 0x80;
            var iv = GpCrypto.AesCbc(responseCounter, EncKey, new byte[16]);
            var decrypted = GpCrypto.AesCbcDecrypt(data, EncKey, iv);
            data = GpCrypto.Unpad80(decrypted);
        }

        return GpUtils.Concatenate(data, [sw1, sw2]);
    }
}
