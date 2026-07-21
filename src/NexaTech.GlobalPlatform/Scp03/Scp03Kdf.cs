using System.Security.Cryptography;

namespace NexaTech.GlobalPlatform.Scp03;

/// <summary>
/// NIST SP 800-108 KDF in counter mode with AES-CMAC as the PRF, using the derivation-data
/// layout GP Amendment D §4.1.5 prescribes:
/// label (11 zero bytes ‖ derivation constant) ‖ 0x00 ‖ L (2 bytes BE) ‖ i (1 byte, from 1) ‖ context.
/// The counter therefore sits in the middle of the fixed data (CAVP: CTRLOCATION=MIDDLE_FIXED, RLEN=8).
/// </summary>
internal static class Scp03Kdf
{
    // Data derivation constants, GP Amendment D Table 4-1.
    public const byte DdcCardCryptogram = 0x00;
    public const byte DdcHostCryptogram = 0x01;
    public const byte DdcSEnc = 0x04;
    public const byte DdcSMac = 0x06;
    public const byte DdcSRmac = 0x07;

    /// <summary>
    /// Derives <c>output.Length</c> bytes (8 for cryptograms, 16/32 for session keys) from the
    /// PRF keyed with a static key, over <paramref name="context"/> (host ‖ card challenge).
    /// </summary>
    public static void Derive(CmacPrf prf, byte derivationConstant, ReadOnlySpan<byte> context, Span<byte> output)
    {
        // label ‖ separator ‖ L — everything before the counter byte.
        Span<byte> before = stackalloc byte[11 + 1 + 1 + 2];
        before.Clear();
        before[11] = derivationConstant;
        var bits = output.Length * 8;
        before[13] = (byte)(bits >> 8);
        before[14] = (byte)bits;

        DeriveRaw(prf, before, context, output);
    }

    /// <summary>
    /// The raw SP 800-108 counter-mode core: output blocks are PRF(before ‖ i ‖ after), i = 1….
    /// Exposed separately so NIST CAVP KBKDF vectors can drive it directly.
    /// </summary>
    public static void DeriveRaw(CmacPrf prf, ReadOnlySpan<byte> fixedBefore, ReadOnlySpan<byte> fixedAfter, Span<byte> output)
    {
        Span<byte> data = stackalloc byte[fixedBefore.Length + 1 + fixedAfter.Length];
        fixedBefore.CopyTo(data);
        fixedAfter.CopyTo(data[(fixedBefore.Length + 1)..]);

        Span<byte> block = stackalloc byte[CmacPrf.BlockSize];
        byte counter = 1;
        for (var offset = 0; offset < output.Length; offset += CmacPrf.BlockSize, counter++)
        {
            data[fixedBefore.Length] = counter;
            prf.Compute(data, block);
            var take = Math.Min(CmacPrf.BlockSize, output.Length - offset);
            block[..take].CopyTo(output[offset..]);
        }
        CryptographicOperations.ZeroMemory(block);
        CryptographicOperations.ZeroMemory(data);
    }
}
