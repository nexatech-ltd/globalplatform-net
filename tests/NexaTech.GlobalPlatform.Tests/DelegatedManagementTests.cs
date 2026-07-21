using System.Security.Cryptography;
using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Scp;

namespace NexaTech.GlobalPlatform.Tests;

// Ported/adapted from GlobalPlatformPro TestDMTokenizer plus DAP/receipt coverage.
public class DelegatedManagementTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void RsaTokenizer_Delete_AppendsTagAnd128ByteToken()
    {
        using var rsa = RSA.Create(1024);
        var tokenizer = DmTokenizer.ForPrivateKey(rsa);

        // DELETE 80 E4 02 00 01 00
        var tokenized = tokenizer.Tokenize(Hex("80E402000100"));
        var data = ApduCodec.ParseCommand(tokenized).Data;

        Assert.Equal(132, data.Length);   // 1 original + 0x9E + 0x81 0x80 + 128-byte signature
        Assert.Equal(0x9E, data[1]);
    }

    [Fact]
    public void NullTokenizer_Install_AppendsZeroTokenLength()
    {
        var tokenizer = DmTokenizer.None();

        // INSTALL 80 E6 02 00 01 00
        var tokenized = tokenizer.Tokenize(Hex("80E602000100"));
        Assert.Equal(new byte[] { 0, 0 }, ApduCodec.ParseCommand(tokenized).Data);
    }

    [Fact]
    public void NullTokenizer_Delete_LeavesDataUnchanged()
    {
        var tokenized = DmTokenizer.None().Tokenize(Hex("80E40080054F03A0A1A2"));
        Assert.Equal(Hex("4F03A0A1A2"), ApduCodec.ParseCommand(tokenized).Data);
    }

    [Fact]
    public void AesReceiptVerifier_ValidReceipt_Passes()
    {
        var key = Hex("404142434445464748494A4B4C4D4E4F");
        var context = ReceiptVerifier.Delete(new Aid("A0000000030000"));
        var confirmationData = Hex("0011"); // sequence counter + confirmation

        // Build a response the card would send: [total][receiptLen][receipt(16)][confirmationData]
        var receipt = GpCrypto.AesCmac(key, GpUtils.Concatenate(confirmationData, context), 128);
        byte[] data = [(byte)(1 + 1 + receipt.Length + confirmationData.Length - 1), (byte)receipt.Length, .. receipt, .. confirmationData];
        var response = ResponseApdu.Parse([.. data, 0x90, 0x00]);

        Assert.True(ReceiptVerifier.ForAesKey(key).Check(response, context));
    }

    [Fact]
    public void AesReceiptVerifier_TamperedReceipt_Throws()
    {
        var key = Hex("404142434445464748494A4B4C4D4E4F");
        var context = ReceiptVerifier.Delete(new Aid("A0000000030000"));
        var receipt = new byte[16]; // wrong receipt, no confirmation data
        byte[] raw = [(byte)(1 + receipt.Length), (byte)receipt.Length, .. receipt, 0x90, 0x00];

        Assert.IsType<GpException>(
            Record.Exception(() => ReceiptVerifier.ForAesKey(key).Check(ResponseApdu.Parse(raw), context)));
    }

    [Fact]
    public void AesReceiptVerifier_NoReceipt_Passes()
    {
        var response = ResponseApdu.Parse(Hex("009000"));
        Assert.True(ReceiptVerifier.ForAesKey(Hex("404142434445464748494A4B4C4D4E4F")).Check(response, []));
    }

    [Fact]
    public void DapSigner_Rsa_ProducesVerifiableSignature()
    {
        var cap = SampleCap();
        using var rsa = RSA.Create(1024);
        var sig = DapSigner.Sign(cap, rsa, GpData.Lfdbh.Sha256);

        var dtbs = cap.GetLoadFileDataHash(HashAlgorithmName.SHA256);
        Assert.True(rsa.VerifyData(dtbs, sig, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void DapSigner_Ecdsa_ProducesRawRsSignature()
    {
        var cap = SampleCap();
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sig = DapSigner.Sign(cap, ec, GpData.Lfdbh.Sha256);

        Assert.Equal(64, sig.Length); // raw R‖S for P-256
        var dtbs = cap.GetLoadFileDataHash(HashAlgorithmName.SHA256);
        Assert.True(ec.VerifyData(dtbs, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    private static NexaTech.GlobalPlatform.CapFiles.CapFile SampleCap()
    {
        using var ms = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, true))
        {
            void Add(string name, byte[] d)
            {
                using var s = zip.CreateEntry("pkg/javacard/" + name).Open();
                s.Write(d);
            }
            Add("Header.cap", [0x01, 0x00, 0x14, 0xDE, 0xCA, 0xFF, 0xED, 0x00, 0x02, 0x05, 0x01, 0x01, 0x07,
                0xF0, 0x4F, 0x4D, 0x4E, 0x49, 0x43, 0x01]);
        }
        return NexaTech.GlobalPlatform.CapFiles.CapFile.FromBytes(ms.ToArray());
    }
}
