using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Scp;

namespace NexaTech.GlobalPlatform.Tests;

// Ported from GlobalPlatformPro TestPlaintextKeys — cryptographic correctness verified via KCVs.
public class PlaintextKeysTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);
    private static string Kcv(byte[] key) => Convert.ToHexString(GpCrypto.Kcv3Des(key));
    private static string KcvAes(byte[] key) => Convert.ToHexString(GpCrypto.KcvAes(key));

    private static readonly byte[] Key16 = Hex("404142434445464748494A4B4C4D4E4F");
    private static readonly byte[] Key24 = Hex("404142434445464748494A4B4C4D4E4F5051525354555657");
    private static readonly byte[] Key32 = Hex("404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F");
    private static readonly byte[] Kdd = Hex("00010203040506070809");

    [Fact]
    public void Diversify_Emv_Scp02()
    {
        var keys = PlaintextKeys.FromMasterKey(Key16, PlaintextKeys.KdfTemplates["emv"]).Diversify(ScpVersion.Scp02, Kdd);
        Assert.Equal("C33013", Convert.ToHexString(keys.Kcv(KeyPurpose.Enc)));
        Assert.Equal("6F4CA6", Convert.ToHexString(keys.Kcv(KeyPurpose.Mac)));
        Assert.Equal("BB8179", Convert.ToHexString(keys.Kcv(KeyPurpose.Dek)));
    }

    [Fact]
    public void Diversify_Visa2_Scp02()
    {
        var keys = PlaintextKeys.FromMasterKey(Key16, PlaintextKeys.KdfTemplates["visa2"]).Diversify(ScpVersion.Scp02, Kdd);
        Assert.Equal("2BE598", Convert.ToHexString(keys.Kcv(KeyPurpose.Enc)));
        Assert.Equal("58DA38", Convert.ToHexString(keys.Kcv(KeyPurpose.Mac)));
        Assert.Equal("3C328E", Convert.ToHexString(keys.Kcv(KeyPurpose.Dek)));
    }

    [Theory]
    [InlineData("kdf3", "E79C05", "D1BD77", "3FDE8C")]
    public void Diversify_Kdf3_Scp03_Aes128(string tmpl, string enc, string mac, string dek)
    {
        var keys = PlaintextKeys.FromMasterKey(Key16, PlaintextKeys.KdfTemplates[tmpl]).Diversify(ScpVersion.Scp03, Kdd);
        Assert.Equal(enc, Convert.ToHexString(keys.Kcv(KeyPurpose.Enc)));
        Assert.Equal(mac, Convert.ToHexString(keys.Kcv(KeyPurpose.Mac)));
        Assert.Equal(dek, Convert.ToHexString(keys.Kcv(KeyPurpose.Dek)));
    }

    [Fact]
    public void Diversify_Kdf3_Scp03_Aes192()
    {
        var keys = PlaintextKeys.FromMasterKey(Key24, PlaintextKeys.KdfTemplates["kdf3"]).Diversify(ScpVersion.Scp03, Kdd);
        Assert.Equal("1DE8EA", Convert.ToHexString(keys.Kcv(KeyPurpose.Enc)));
        Assert.Equal("47C00C", Convert.ToHexString(keys.Kcv(KeyPurpose.Mac)));
        Assert.Equal("C04D76", Convert.ToHexString(keys.Kcv(KeyPurpose.Dek)));
    }

    [Fact]
    public void Diversify_Kdf3_Scp03_Aes256()
    {
        var keys = PlaintextKeys.FromMasterKey(Key32, PlaintextKeys.KdfTemplates["kdf3"]).Diversify(ScpVersion.Scp03, Kdd);
        Assert.Equal("2972D2", Convert.ToHexString(keys.Kcv(KeyPurpose.Enc)));
        Assert.Equal("036F94", Convert.ToHexString(keys.Kcv(KeyPurpose.Mac)));
        Assert.Equal("5D57B8", Convert.ToHexString(keys.Kcv(KeyPurpose.Dek)));
    }

    [Fact]
    public void Diversify_Kdf3_ExternalVector()
    {
        var kdd = Hex("D9B1DE5D0362DEDCE4FB");
        var master = Hex("8C72C72CF908411653018807950D82FBAD947562F0828A0B10B8B9606ABF3BCD");
        var expectedEnc = Hex("9AAC5D0B3601F89438A0D9D0B6B256CFB47E6462DFA5228D3420C4AC7C224781");

        var keys = PlaintextKeys.FromMasterKey(master, PlaintextKeys.KdfTemplates["kdf3"]).Diversify(ScpVersion.Scp03, kdd);
        Assert.Equal(GpCrypto.KcvAes(expectedEnc), keys.Kcv(KeyPurpose.Enc));
    }

    [Fact]
    public void SessionKeys_Scp02()
    {
        var keys = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        keys.Diversify(ScpVersion.Scp02, Kdd);
        var seq = new byte[2];

        Assert.Equal("F2DCDD", Kcv(keys.GetSessionKey(KeyPurpose.Enc, seq)!));
        Assert.Equal("5FCC69", Kcv(keys.GetSessionKey(KeyPurpose.Mac, seq)!));
        Assert.Equal("85272E", Kcv(keys.GetSessionKey(KeyPurpose.Dek, seq)!));
        Assert.Equal("9F749A", Kcv(keys.GetSessionKey(KeyPurpose.Rmac, seq)!));
    }

    [Fact]
    public void SessionKeys_Scp03()
    {
        var keys = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        keys.Diversify(ScpVersion.Scp03, Kdd);

        Assert.Equal("C25559", KcvAes(keys.GetSessionKey(KeyPurpose.Enc, Kdd)!));
        Assert.Equal("0E12CC", KcvAes(keys.GetSessionKey(KeyPurpose.Mac, Kdd)!));
        Assert.Equal("504A77", KcvAes(keys.GetSessionKey(KeyPurpose.Dek, Kdd)!)); // static in SCP03
        Assert.Equal("9ACB9C", KcvAes(keys.GetSessionKey(KeyPurpose.Rmac, Kdd)!));
    }

    [Fact]
    public void SessionKeys_Scp01_RmacIsNull()
    {
        var keys = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        keys.Diversify(ScpVersion.Scp01, Kdd);
        var ctx = new byte[16];

        Assert.Equal("FDDAF8", Kcv(keys.GetSessionKey(KeyPurpose.Enc, ctx)!));
        Assert.Equal("8BAF47", Kcv(keys.GetSessionKey(KeyPurpose.Dek, ctx)!)); // static in SCP01
        Assert.Null(keys.GetSessionKey(KeyPurpose.Rmac, ctx));
    }

    [Fact]
    public void KeyEncryption_Scp01()
    {
        var keys = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        keys.Diversify(ScpVersion.Scp01, Kdd);
        var toEncrypt = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        toEncrypt.Diversify(ScpVersion.Scp01, Kdd);

        var encrypted = keys.EncryptKey(toEncrypt, KeyPurpose.Enc, new byte[2]);
        Assert.Equal("B4BAA89A8CD0292B45210E1BC84B1C31", Convert.ToHexString(encrypted));
    }

    [Fact]
    public void KeyEncryption_Scp02()
    {
        var keys = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        keys.Diversify(ScpVersion.Scp02, Kdd);
        var toEncrypt = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        toEncrypt.Diversify(ScpVersion.Scp02, Kdd);

        var encrypted = keys.EncryptKey(toEncrypt, KeyPurpose.Enc, new byte[2]);
        Assert.Equal("EFBEE6C6D99D7B70BDE9D7E927F020AF", Convert.ToHexString(encrypted));
    }

    [Fact]
    public void Scp3Kdf_MatchesVector()
    {
        var keys = PlaintextKeys.FromKeys(Key16, Key16, Key16);
        var result = keys.Scp3Kdf(KeyPurpose.Enc, new byte[16], new byte[16], 16);
        Assert.Equal("BD8165", KcvAes(result));
    }
}
