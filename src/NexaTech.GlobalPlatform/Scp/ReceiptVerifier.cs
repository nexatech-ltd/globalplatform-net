// Ported from pro.javacard.gp.ReceiptVerifier — © 2024 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Scp;

/// <summary>Verifies Delegated Management confirmation receipts returned by INSTALL/LOAD/DELETE.</summary>
public abstract class ReceiptVerifier
{
    /// <summary>Returns true if the receipt is valid (or absent); throws on mismatch unless log-only.</summary>
    public abstract bool Check(ResponseApdu response, byte[] context);

    // response = [totalLen][receiptLen][receipt…][confirmationData…]
    private static byte[] GetReceipt(byte[] data) => data.AsSpan(2, data[1]).ToArray();
    private static byte[] GetConfirmationData(byte[] data) => data.AsSpan(2 + data[1], data[0] + 1 - (2 + data[1])).ToArray();

    public static ReceiptVerifier Null() => new NullVerifier();
    public static ReceiptVerifier ForAesKey(byte[] aesKey, bool logOnly = false) => new AesReceiptVerifier(aesKey, logOnly);

    // Context generators (GP §9 confirmation data) for the different operations.
    public static byte[] Load(Aid pkg, Aid sd) => [(byte)pkg.Length, .. pkg.Span, (byte)sd.Length, .. sd.Span];

    public static byte[] InstallMakeSelectable(Aid pkg, Aid instance) =>
        [(byte)pkg.Length, .. pkg.Span, (byte)instance.Length, .. instance.Span];

    public static byte[] Extradite(Aid from, Aid what, Aid to) =>
        [(byte)from.Length, .. from.Span, (byte)what.Length, .. what.Span, (byte)to.Length, .. to.Span];

    public static byte[] Delete(Aid what) => [(byte)what.Length, .. what.Span];

    private sealed class NullVerifier : ReceiptVerifier
    {
        public override bool Check(ResponseApdu response, byte[] context) => true;
    }

    private sealed class AesReceiptVerifier(byte[] aesKey, bool logOnly) : ReceiptVerifier
    {
        private readonly byte[] _aesKey = (byte[])aesKey.Clone();

        public override bool Check(ResponseApdu response, byte[] context)
        {
            var data = response.Data.ToArray();
            if (data.Length == 0 || data[0] == 0x00)
            {
                return true; // no receipt
            }
            var card = GetReceipt(data);
            var confData = GetConfirmationData(data);
            var expected = GpCrypto.AesCmac(_aesKey, GpUtils.Concatenate(confData, context), 128);
            var verified = expected.AsSpan().SequenceEqual(card);
            if (!verified && !logOnly)
            {
                throw new GpException("Receipt verification failed");
            }
            return verified;
        }
    }
}
