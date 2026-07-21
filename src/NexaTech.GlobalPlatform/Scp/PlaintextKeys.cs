// Ported from pro.javacard.gp.keys.PlaintextKeys / GPCardKeys — © Martin Paljak, LGPL-3.0-or-later.
// Static (plaintext) card keys with per-session derivation for SCP01/02/03 and optional key
// diversification (Visa/Visa2/EMV/KDF3) via the GlobalPlatformPro template DSL.
namespace NexaTech.GlobalPlatform.Scp;

/// <summary>The purpose of a key; the value is the one-based id used in derivation.</summary>
public enum KeyPurpose
{
    Enc = 1,
    Mac = 2,
    Dek = 3,
    Rmac = 4,
}

public sealed class PlaintextKeys
{
    /// <summary>Factory default GlobalPlatform test key.</summary>
    public static byte[] DefaultKeyBytes => Convert.FromHexString("404142434445464748494A4B4C4D4E4F");

    private static readonly Dictionary<KeyPurpose, byte[]> Scp02Constants = new()
    {
        [KeyPurpose.Mac] = [0x01, 0x01],
        [KeyPurpose.Rmac] = [0x01, 0x02],
        [KeyPurpose.Dek] = [0x01, 0x81],
        [KeyPurpose.Enc] = [0x01, 0x82],
    };

    private static readonly Dictionary<KeyPurpose, byte> Scp03Constants = new()
    {
        [KeyPurpose.Enc] = 0x04,
        [KeyPurpose.Mac] = 0x06,
        [KeyPurpose.Rmac] = 0x07,
    };

    /// <summary>Named key-diversification templates (GlobalPlatformPro).</summary>
    public static readonly IReadOnlyDictionary<string, string> KdfTemplates = new Dictionary<string, string>
    {
        ["emv"] = "$4 $5 $6 $7 $8 $9 0xF0 $k $4 $5 $6 $7 $8 $9 0x0F $k",
        ["visa2"] = "$0 $1 $4 $5 $6 $7 0xF0 $k $0 $1 $4 $5 $6 $7 0x0F $k",
        ["visa"] = "$0 $1 $2 $3 $8 $9 0xF0 $k $0 $1 $2 $3 $8 $9 0x0F $k",
        ["kdf3"] = "$_ 0x00 0x00 0x00 $k 0x00 $0 $1 $2 $3 $4 $5 $6 $7 $8 $9",
    };

    private static readonly KeyPurpose[] CardKeyPurposes = [KeyPurpose.Enc, KeyPurpose.Mac, KeyPurpose.Dek];

    private readonly Dictionary<KeyPurpose, byte[]> _cardKeys;
    private ScpVersion? _scp;
    private string? _kdfTemplate;

    private PlaintextKeys(byte[] enc, byte[] mac, byte[] dek, string? kdf)
    {
        _cardKeys = new Dictionary<KeyPurpose, byte[]>
        {
            [KeyPurpose.Enc] = (byte[])enc.Clone(),
            [KeyPurpose.Mac] = (byte[])mac.Clone(),
            [KeyPurpose.Dek] = (byte[])dek.Clone(),
        };
        _kdfTemplate = kdf;
    }

    public int Version { get; set; }
    public int KeyId { get; init; }

    /// <summary>True if the keys are AES (SCP03 or key longer than 16 bytes), else 3DES.</summary>
    public bool IsAes => _cardKeys[KeyPurpose.Enc].Length > 16 || _scp == ScpVersion.Scp03;
    public int KeyLength => _cardKeys[KeyPurpose.Enc].Length;

    public static PlaintextKeys FromKeys(byte[] enc, byte[] mac, byte[] dek) => new(enc, mac, dek, null);
    public static PlaintextKeys FromMasterKey(byte[] key) => new(key, key, key, null);
    public static PlaintextKeys FromMasterKey(byte[] key, string kdf) => new(key, key, key, kdf);
    public static PlaintextKeys DefaultKey() => FromMasterKey(DefaultKeyBytes);

    public void SetDiversifier(string template)
    {
        if (_kdfTemplate is not null)
        {
            throw new InvalidOperationException("KDF already set");
        }
        _kdfTemplate = template;
    }

    /// <summary>Fixes the SCP version and, if a template is set, diversifies the card keys from the KDD.</summary>
    public PlaintextKeys Diversify(ScpVersion scp, byte[] kdd)
    {
        if (kdd.Length > 10)
        {
            throw new ArgumentException($"KDD too long: {kdd.Length}", nameof(kdd));
        }
        _scp = scp;
        if (_kdfTemplate is not null)
        {
            foreach (var p in CardKeyPurposes)
            {
                _cardKeys[p] = DiversifyKey(_cardKeys[p], p, kdd, _kdfTemplate);
            }
        }
        return this;
    }

    public byte[]? GetSessionKey(KeyPurpose p, byte[] sessionContext) => _scp switch
    {
        ScpVersion.Scp01 => DeriveSessionKeyScp01(_cardKeys[SourcePurpose(p)], p, sessionContext),
        ScpVersion.Scp02 => DeriveSessionKeyScp02(_cardKeys[SourcePurpose(p)], p, sessionContext),
        ScpVersion.Scp03 => DeriveSessionKeyScp03(_cardKeys[SourcePurpose(p)], p, sessionContext),
        _ => throw new GpException("SCP version not set; call Diversify first."),
    };

    private static KeyPurpose SourcePurpose(KeyPurpose p) => p == KeyPurpose.Rmac ? KeyPurpose.Mac : p;

    /// <summary>Encrypts data with the (session) DEK.</summary>
    public byte[] Encrypt(byte[] data, byte[] sessionContext) => _scp switch
    {
        ScpVersion.Scp02 => GpCrypto.Des3Ecb(data, DeriveSessionKeyScp02(_cardKeys[KeyPurpose.Dek], KeyPurpose.Dek, sessionContext)),
        ScpVersion.Scp01 => GpCrypto.Des3Ecb(data, _cardKeys[KeyPurpose.Dek]),
        ScpVersion.Scp03 => GpCrypto.AesCbc(data, _cardKeys[KeyPurpose.Dek], new byte[16]),
        _ => throw new GpException("SCP version not set."),
    };

    /// <summary>Encrypts another key's value with this key set's DEK (for PUT KEY).</summary>
    public byte[] EncryptKey(PlaintextKeys other, KeyPurpose p, byte[] sessionContext)
    {
        switch (_scp)
        {
            case ScpVersion.Scp01:
                return GpCrypto.Des3Ecb(other._cardKeys[p], _cardKeys[KeyPurpose.Dek]);
            case ScpVersion.Scp02:
                var sdek = DeriveSessionKeyScp02(_cardKeys[KeyPurpose.Dek], KeyPurpose.Dek, sessionContext);
                return GpCrypto.Des3Ecb(other._cardKeys[p], sdek);
            case ScpVersion.Scp03:
                var otherKey = other._cardKeys[p];
                var n = otherKey.Length % 16 + 1;
                var plaintext = GpCrypto.Random(n * otherKey.Length);
                otherKey.CopyTo(plaintext, 0);
                return GpCrypto.AesCbc(plaintext, _cardKeys[KeyPurpose.Dek], new byte[16]);
            default:
                throw new GpException("SCP version not set.");
        }
    }

    public byte[] Kcv(KeyPurpose p) => _scp == ScpVersion.Scp03
        ? GpCrypto.KcvAes(_cardKeys[p])
        : GpCrypto.Kcv3Des(_cardKeys[p]);

    public byte[] Scp3Kdf(KeyPurpose p, byte[] a, byte[] b, int bytes) =>
        GpCrypto.Scp03KdfRaw(_cardKeys[p], a, b, bytes);

    private static byte[]? DeriveSessionKeyScp01(byte[] cardKey, KeyPurpose p, byte[] kdd)
    {
        if (p == KeyPurpose.Dek) return cardKey;
        if (p == KeyPurpose.Rmac) return null;
        var derivationData = new byte[16];
        kdd.AsSpan(12, 4).CopyTo(derivationData);
        kdd.AsSpan(0, 4).CopyTo(derivationData.AsSpan(4));
        kdd.AsSpan(8, 4).CopyTo(derivationData.AsSpan(8));
        kdd.AsSpan(4, 4).CopyTo(derivationData.AsSpan(12));
        return GpCrypto.Des3Ecb(derivationData, cardKey);
    }

    private static byte[] DeriveSessionKeyScp02(byte[] cardKey, KeyPurpose p, byte[] sequence)
    {
        var derivationData = new byte[16];
        Scp02Constants[p].CopyTo(derivationData, 0);       // constant(2)
        sequence.AsSpan(0, 2).CopyTo(derivationData.AsSpan(2)); // counter(2), then 12 zero bytes
        return GpCrypto.Des3Cbc(derivationData, cardKey, new byte[8]);
    }

    private static byte[] DeriveSessionKeyScp03(byte[] cardKey, KeyPurpose p, byte[] kdd)
    {
        if (p == KeyPurpose.Dek) return cardKey;
        return GpCrypto.Scp03Kdf(cardKey, Scp03Constants[p], kdd, cardKey.Length * 8);
    }

    private byte[] DiversifyKey(byte[] k, KeyPurpose usage, byte[] kdd, string kdf)
    {
        var template = ExpandTemplate(kdf, kdd, (byte)usage);
        if (_scp == ScpVersion.Scp03)
        {
            template = BitLengthTemplate(template, k.Length * 8);
            var a = FinalizeTemplate(BlockA(template));
            var b = FinalizeTemplate(BlockB(template));
            return GpCrypto.Scp03KdfRaw(k, a, b, k.Length);
        }
        return GpCrypto.Des3Ecb(FinalizeTemplate(template), k);
    }

    // --- Template DSL (GlobalPlatformPro) ---

    internal static string ExpandTemplate(string template, byte[] kdd, byte keyType)
    {
        template = template.ToLowerInvariant().Replace(" ", "").Replace("0x", "");
        for (var i = 0; i < kdd.Length; i++)
        {
            template = template.Replace($"${i:x}", $"{kdd[i]:x2}");
        }
        return template.Replace("$k", $"{keyType:x2}"); // $_ / $l$l resolved later
    }

    internal static string BitLengthTemplate(string template, int bits) =>
        template.Replace("$l$l", $"{bits:x4}");

    internal static string BlockA(string template)
    {
        var pos = template.IndexOf("$_", StringComparison.Ordinal);
        return pos == -1 ? throw new ArgumentException($"Invalid template (missing '$_'): {template}") : template[..pos];
    }

    internal static string BlockB(string template)
    {
        var pos = template.IndexOf("$_", StringComparison.Ordinal);
        return pos == -1 ? throw new ArgumentException($"Invalid template (missing '$_'): {template}") : template[(pos + 2)..];
    }

    internal static byte[] FinalizeTemplate(string template) => template.Contains('$')
        ? throw new ArgumentException($"Invalid template (still includes '$'): {template}")
        : Convert.FromHexString(template);
}
