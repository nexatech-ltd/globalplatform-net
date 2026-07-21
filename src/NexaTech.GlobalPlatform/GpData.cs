// Ported from pro.javacard.gp.GPData — © 2015-2017 Martin Paljak, LGPL-3.0-or-later.
// Functional core only: status-word table, Load File Data Block hash algorithms, and the
// capability signature bit field. The CLI pretty-printers (card data / capabilities) are omitted.
using System.Security.Cryptography;
using NexaTech.GlobalPlatform.Data;

namespace NexaTech.GlobalPlatform;

public static class GpData
{
    /// <summary>Default ISD AID reported by cards that expose it via GET DATA.</summary>
    public static readonly byte[] DefaultIsd = Convert.FromHexString("A000000151000000");

    private static readonly Dictionary<int, string> StatusWords = new()
    {
        [0x6400] = "No specific diagnosis",
        [0x6700] = "Wrong length (Lc)",
        [0x6D00] = "Invalid INStruction",
        [0x6E00] = "Invalid CLAss",
        [0x6283] = "Card Life Cycle State is CARD_LOCKED",
        [0x6438] = "Imported package not available",
        [0x6581] = "Memory failure",
        [0x6882] = "Secure messaging not supported",
        [0x6982] = "Security status not satisfied",
        [0x6985] = "Conditions of use not satisfied",
        [0x6999] = "Applet selection failed",
        [0x6A80] = "Wrong data/incorrect values in data",
        [0x6A81] = "Function not supported e.g. card Life Cycle State is CARD_LOCKED",
        [0x6A82] = "Application/file not found",
        [0x6A84] = "Not enough memory space",
        [0x6A86] = "Incorrect P1/P2",
        [0x6A88] = "Referenced data not found",
    };

    public static string Sw2Str(int sw) =>
        StatusWords.TryGetValue(sw, out var msg) ? $"0x{sw:X4} ({msg})" : $"0x{sw:X4}";

    /// <summary>Load File Data Block Hash algorithms (INSTALL[for load] tag values).</summary>
    public enum Lfdbh
    {
        Sha1 = 0x01,
        Sha256 = 0x02,
        Sha384 = 0x03,
        Sha512 = 0x04,
    }

    public static HashAlgorithmName ToHashAlgorithm(this Lfdbh h) => h switch
    {
        Lfdbh.Sha1 => HashAlgorithmName.SHA1,
        Lfdbh.Sha256 => HashAlgorithmName.SHA256,
        Lfdbh.Sha384 => HashAlgorithmName.SHA384,
        Lfdbh.Sha512 => HashAlgorithmName.SHA512,
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };

    public static Lfdbh? LfdbhByValue(int value) =>
        Enum.IsDefined((Lfdbh)value) ? (Lfdbh)value : null;

    public static List<Lfdbh> LfdbhFromBytes(ReadOnlySpan<byte> v)
    {
        var result = new List<Lfdbh>(v.Length);
        foreach (var b in v)
        {
            result.Add(LfdbhByValue(b & 0xFF) ?? throw new GpDataException("Invalid LFDBH value", v));
        }
        return result;
    }

    /// <summary>Signature/verification cipher capabilities (GPC 2.3.1 Tables H-9/H-10).</summary>
    public enum Signature
    {
        Rsa1024Sha1,
        RsaPssSha256,
        DesMac,
        CmacAes128,
        CmacAes192,
        CmacAes256,
        Eccp256Sha256,
        Eccp384Sha384,
        Eccp512Sha512,
        Eccp521Sha512,
        Rfu,
    }

    private static readonly Signature[] AllSignatures =
    [
        Signature.Rsa1024Sha1, Signature.RsaPssSha256, Signature.DesMac, Signature.CmacAes128,
        Signature.CmacAes192, Signature.CmacAes256, Signature.Eccp256Sha256, Signature.Eccp384Sha384,
        Signature.Eccp512Sha512, Signature.Eccp521Sha512, Signature.Rfu,
    ];

    private static (int N, byte Mask) SignatureDef(Signature s) => s switch
    {
        Signature.Rsa1024Sha1 => (0, 0x01),
        Signature.RsaPssSha256 => (0, 0x02),
        Signature.DesMac => (0, 0x04),
        Signature.CmacAes128 => (0, 0x08),
        Signature.CmacAes192 => (0, 0x10),
        Signature.CmacAes256 => (0, 0x20),
        Signature.Eccp256Sha256 => (0, 0x40),
        Signature.Eccp384Sha384 => (0, 0x80),
        Signature.Eccp512Sha512 => (1, 0x01),
        Signature.Eccp521Sha512 => (1, 0x02),
        Signature.Rfu => (1, 0xFC),
        _ => throw new ArgumentOutOfRangeException(nameof(s)),
    };

    public static HashSet<Signature> ParseSignatures(ReadOnlySpan<byte> bytes)
    {
        var result = new HashSet<Signature>();
        foreach (var s in AllSignatures)
        {
            var (n, mask) = SignatureDef(s);
            if (n < bytes.Length && (bytes[n] & mask) == mask)
            {
                result.Add(s);
            }
        }
        return result;
    }
}
