// Ported from pro.javacard.gp.SecureChannelWrapper — © 2015-2018 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Scp;

/// <summary>
/// Base for the per-SCP command/response protection. Operates on raw APDU bytes: <see cref="Wrap"/>
/// takes an unwrapped command APDU and returns the protected one; <see cref="Unwrap"/> takes a raw
/// response (data ‖ SW1 SW2) and returns the verified/decrypted one.
/// </summary>
internal abstract class SecureChannelWrapper
{
    protected readonly int BlockSize;
    protected readonly byte[] EncKey;
    protected readonly byte[] MacKey;
    protected readonly byte[]? RmacKey;

    protected bool Mac;
    protected bool Enc;
    protected bool Rmac;
    protected bool Renc;

    protected SecureChannelWrapper(byte[] enc, byte[] mac, byte[]? rmac, int blockSize)
    {
        Mac = true; // always start in MAC mode, for EXTERNAL AUTHENTICATE
        EncKey = (byte[])enc.Clone();
        MacKey = (byte[])mac.Clone();
        RmacKey = rmac is null ? null : (byte[])rmac.Clone();
        BlockSize = blockSize;
    }

    internal int GetBlockSize()
    {
        var res = BlockSize;
        if (Mac) res -= 8;
        if (Enc) res -= 8;
        return res;
    }

    public abstract byte[] Wrap(ReadOnlySpan<byte> command);

    public abstract byte[] Unwrap(ReadOnlySpan<byte> response);

    public void SetSecurityLevel(ApduMode mode)
    {
        Mac = mode.HasFlag(ApduMode.Mac);
        Enc = mode.HasFlag(ApduMode.Enc);
        Rmac = mode.HasFlag(ApduMode.Rmac);
        Renc = mode.HasFlag(ApduMode.Renc);
    }

    protected static (byte[] Data, byte Sw1, byte Sw2) SplitResponse(ReadOnlySpan<byte> response)
    {
        if (response.Length < 2)
        {
            throw new GpException("Response APDU shorter than 2 bytes.");
        }
        return (response[..^2].ToArray(), response[^2], response[^1]);
    }
}
