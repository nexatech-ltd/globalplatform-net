// Ported from pro.javacard.gp.GPRegistryEntry.Privilege and pro.javacard.gp.data.BitField
// — © Martin Paljak, LGPL-3.0-or-later.
// Adaptation note: Java models bit fields with an enum implementing a generic interface; C# enums
// cannot carry behaviour, so the byte/mask definitions live in the Privileges helper's switch
// (AOT-safe — no reflection).
namespace NexaTech.GlobalPlatform.Data;

/// <summary>
/// Card Content Management privileges (GP 2.2.1 §11.1.2 Tables 11-7/8/9; GP 2.1.1 Table 9-7).
/// A privilege is present when <c>(bytes[n] &amp; mask) == mask</c>, so masks may overlap.
/// </summary>
public enum Privilege
{
    // 1st byte
    SecurityDomain,
    DapVerification,
    DelegatedManagement,
    CardLock,
    CardTerminate,
    CardReset,
    CvmManagement,
    MandatedDapVerification,
    // 2nd byte
    TrustedPath,
    AuthorizedManagement,
    TokenVerification,
    GlobalDelete,
    GlobalLock,
    GlobalRegistry,
    FinalApplication,
    GlobalService,
    // 3rd byte
    ReceiptGeneration,
    CipheredLoadFileDataBlock,
    ContactlessActivation,
    ContactlessSelfActivation,
    PrivacyTrusted,
    // Last 3 bits are RFU
    Rfu,
}

public static class Privileges
{
    private static readonly Privilege[] All =
    [
        Privilege.SecurityDomain, Privilege.DapVerification, Privilege.DelegatedManagement,
        Privilege.CardLock, Privilege.CardTerminate, Privilege.CardReset, Privilege.CvmManagement,
        Privilege.MandatedDapVerification, Privilege.TrustedPath, Privilege.AuthorizedManagement,
        Privilege.TokenVerification, Privilege.GlobalDelete, Privilege.GlobalLock, Privilege.GlobalRegistry,
        Privilege.FinalApplication, Privilege.GlobalService, Privilege.ReceiptGeneration,
        Privilege.CipheredLoadFileDataBlock, Privilege.ContactlessActivation,
        Privilege.ContactlessSelfActivation, Privilege.PrivacyTrusted, Privilege.Rfu,
    ];

    // (byteIndex, mask) definition per privilege.
    private static (int N, byte Mask) Def(Privilege p) => p switch
    {
        Privilege.SecurityDomain => (0, 0x80),
        Privilege.DapVerification => (0, 0xC0),
        Privilege.DelegatedManagement => (0, 0xA0),
        Privilege.CardLock => (0, 0x10),
        Privilege.CardTerminate => (0, 0x08),
        Privilege.CardReset => (0, 0x04),
        Privilege.CvmManagement => (0, 0x02),
        Privilege.MandatedDapVerification => (0, 0xC1),
        Privilege.TrustedPath => (1, 0x80),
        Privilege.AuthorizedManagement => (1, 0x40),
        Privilege.TokenVerification => (1, 0x20),
        Privilege.GlobalDelete => (1, 0x10),
        Privilege.GlobalLock => (1, 0x08),
        Privilege.GlobalRegistry => (1, 0x04),
        Privilege.FinalApplication => (1, 0x02),
        Privilege.GlobalService => (1, 0x01),
        Privilege.ReceiptGeneration => (2, 0x80),
        Privilege.CipheredLoadFileDataBlock => (2, 0x40),
        Privilege.ContactlessActivation => (2, 0x20),
        Privilege.ContactlessSelfActivation => (2, 0x10),
        Privilege.PrivacyTrusted => (2, 0x08),
        Privilege.Rfu => (2, 0x07),
        _ => throw new ArgumentOutOfRangeException(nameof(p)),
    };

    private static bool Has(ReadOnlySpan<byte> bytes, Privilege p, bool lax)
    {
        var (n, mask) = Def(p);
        if (n >= bytes.Length)
        {
            return lax
                ? false
                : throw new ArgumentException($"Need byte at index {n} but only {bytes.Length} bytes provided");
        }
        return (bytes[n] & mask) == mask;
    }

    /// <summary>Lax parse: never throws on short input; includes RFU if its bits are set.</summary>
    public static HashSet<Privilege> ParseLax(ReadOnlySpan<byte> bytes)
    {
        var result = new HashSet<Privilege>();
        foreach (var p in All)
        {
            if (Has(bytes, p, lax: true))
            {
                result.Add(p);
            }
        }
        return result;
    }

    /// <summary>Strict parse: validates the length and rejects RFU bits (GP privilege field semantics).</summary>
    public static HashSet<Privilege> Parse(ReadOnlySpan<byte> bytes, params int[] validLengths)
    {
        if (validLengths.Length > 0 && Array.IndexOf(validLengths, bytes.Length) < 0)
        {
            throw new ArgumentException(
                $"Privilege field must be {string.Join(",", validLengths)} bytes: {Convert.ToHexString(bytes)}");
        }
        var result = ParseLax(bytes);
        if (result.Contains(Privilege.Rfu))
        {
            throw new ArgumentException($"RFU bits set in privileges: {Convert.ToHexString(bytes)}");
        }
        return result;
    }

    /// <summary>Encodes privileges into a fixed-length byte field by OR-ing their masks.</summary>
    public static byte[] Encode(IEnumerable<Privilege> privileges, int length)
    {
        var result = new byte[length];
        foreach (var p in privileges)
        {
            if (p == Privilege.Rfu)
            {
                throw new ArgumentException("RFU bits should never be serialized");
            }
            var (n, mask) = Def(p);
            if (n < length)
            {
                result[n] |= mask;
            }
        }
        return result;
    }
}
