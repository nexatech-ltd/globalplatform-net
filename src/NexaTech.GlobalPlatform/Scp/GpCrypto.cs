// Ported from pro.javacard.gp.GPCrypto — © 2015-2017 Martin Paljak, LGPL-3.0-or-later.
// The SCP03 primitives (AES-CMAC, SP 800-108 KDF) delegate to our NIST-validated
// CmacPrf/Scp03Kdf; DES/3DES use the BCL. RSA/ECDSA/PEM helpers are ported in stage 7 (DAP).
using System.Security.Cryptography;
using NexaTech.GlobalPlatform.Scp03;

namespace NexaTech.GlobalPlatform.Scp;

/// <summary>Cryptographic primitives for the secure channels and key handling.</summary>
public static class GpCrypto
{
    /// <summary>Cryptographically secure random bytes.</summary>
    public static byte[] Random(int count) => RandomNumberGenerator.GetBytes(count);

    /// <summary>ISO 7816-4 padding: append 0x80 then zeros to the next block boundary (always adds ≥1 byte).</summary>
    public static byte[] Pad80(ReadOnlySpan<byte> text, int blockSize)
    {
        var total = (text.Length / blockSize + 1) * blockSize;
        var result = new byte[total];
        text.CopyTo(result);
        result[text.Length] = 0x80;
        return result;
    }

    /// <summary>Removes ISO 7816-4 padding; throws if the 0x80 marker is absent.</summary>
    public static byte[] Unpad80(ReadOnlySpan<byte> text)
    {
        if (text.Length < 1)
        {
            throw new GpException("Invalid ISO 7816-4 padding");
        }
        var offset = text.Length - 1;
        while (offset > 0 && text[offset] == 0)
        {
            offset--;
        }
        if (text[offset] != 0x80)
        {
            throw new GpException("Invalid ISO 7816-4 padding");
        }
        return text[..offset].ToArray();
    }

    /// <summary>Increments a big-endian counter buffer in place (with carry).</summary>
    public static void BufferIncrement(Span<byte> buffer)
    {
        for (var i = buffer.Length - 1; i >= 0; i--)
        {
            if (buffer[i] != 0xFF)
            {
                buffer[i]++;
                break;
            }
            buffer[i] = 0x00;
        }
    }

    public static byte[] AesCbc(byte[] data, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptCbc(data, iv, PaddingMode.None);
    }

    public static byte[] AesCbcDecrypt(byte[] data, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.DecryptCbc(data, iv, PaddingMode.None);
    }

    // 3DES is implemented as EDE over single-DES one-shots (SP 800-67: C = E_K3(D_K2(E_K1(P)))).
    // This deliberately bypasses the BCL TripleDES weak/degenerate-key rejection so that keys the
    // card accepts (e.g. K1==K2 from the GP key expansion) work here too, matching Java's JCE.
    // Only 3DES encryption is needed by the secure channels; decryption is not implemented.

    public static byte[] Des3Cbc(byte[] data, byte[] key, byte[] iv)
    {
        var k = ResizeDes(key, 24);
        var result = new byte[data.Length];
        Span<byte> block = stackalloc byte[8];
        var prev = (byte[])iv.Clone();
        for (var offset = 0; offset < data.Length; offset += 8)
        {
            for (var i = 0; i < 8; i++)
            {
                block[i] = (byte)(data[offset + i] ^ prev[i]);
            }
            var cipher = Des3EcbBlock(block, k);
            cipher.CopyTo(result, offset);
            prev = cipher;
        }
        return result;
    }

    public static byte[] DesCbc(byte[] data, byte[] key, byte[] iv)
    {
        using var des = DES.Create();
        des.Key = ResizeDes(key, 8);
        return des.EncryptCbc(data, iv, PaddingMode.None);
    }

    public static byte[] DesEcb(byte[] data, byte[] key)
    {
        using var des = DES.Create();
        des.Key = ResizeDes(key, 8);
        return des.EncryptEcb(data, PaddingMode.None);
    }

    public static byte[] Des3Ecb(byte[] data, byte[] key)
    {
        var k = ResizeDes(key, 24);
        var result = new byte[data.Length];
        for (var offset = 0; offset < data.Length; offset += 8)
        {
            Des3EcbBlock(data.AsSpan(offset, 8), k).CopyTo(result, offset);
        }
        return result;
    }

    private static byte[] Des3EcbBlock(ReadOnlySpan<byte> block, byte[] key24)
    {
        var k1 = key24[..8];
        var k2 = key24[8..16];
        var k3 = key24[16..24];
        var t = DesEcbBlock(encrypt: true, block, k1);
        t = DesEcbBlock(encrypt: false, t, k2);
        return DesEcbBlock(encrypt: true, t, k3);
    }

    private static byte[] DesEcbBlock(bool encrypt, ReadOnlySpan<byte> block, byte[] key8)
    {
        using var des = DES.Create();
        des.Key = key8;
        var input = block.ToArray();
        return encrypt ? des.EncryptEcb(input, PaddingMode.None) : des.DecryptEcb(input, PaddingMode.None);
    }

    /// <summary>Full 3DES retail MAC over 0x80-padded data; returns the rightmost 8 bytes (SCP01).</summary>
    public static byte[] Mac3Des(ReadOnlySpan<byte> text, byte[] key, byte[] iv)
    {
        var padded = Pad80(text, 8);
        var cgram = Des3Cbc(padded, key, iv);
        return cgram[^8..];
    }

    /// <summary>The single-DES-then-3DES retail MAC used by SCP02, over 0x80-padded data.</summary>
    public static byte[] MacDes3Des(byte[] key, ReadOnlySpan<byte> data, byte[] iv)
    {
        var d = Pad80(data, 8);
        // For payloads over one block, DES-CBC all but the last block; use its final block as the IV.
        if (d.Length > 8)
        {
            var des = DesCbc(d[..^8], key, iv);
            iv = des[^8..];
        }
        var cgram = Des3Cbc(d[^8..], key, iv);
        return cgram[^8..];
    }

    /// <summary>AES-CMAC (SCP03), truncated to <paramref name="lengthBits"/>.</summary>
    public static byte[] AesCmac(byte[] key, ReadOnlySpan<byte> data, int lengthBits = 128)
    {
        using var prf = new CmacPrf(key);
        Span<byte> mac = stackalloc byte[CmacPrf.BlockSize];
        prf.Compute(data, mac);
        return mac[..(lengthBits / 8)].ToArray();
    }

    /// <summary>SCP03 KDF (GP 2.2.1 Amendment D §4.1.5), counter mode with AES-CMAC as PRF.</summary>
    public static byte[] Scp03Kdf(byte[] key, byte constant, byte[] context, int lengthBits)
    {
        using var prf = new CmacPrf(key);
        var output = new byte[lengthBits / 8];
        Scp03.Scp03Kdf.Derive(prf, constant, context, output);
        return output;
    }

    /// <summary>Generic SP 800-108 counter-mode KDF with arbitrary before/after fixed data (key diversification).</summary>
    public static byte[] Scp03KdfRaw(byte[] key, byte[] before, byte[] after, int bytes)
    {
        using var prf = new CmacPrf(key);
        var output = new byte[bytes];
        Scp03.Scp03Kdf.DeriveRaw(prf, before, after, output);
        return output;
    }

    /// <summary>AES key check value (GP 2.2.1 Amendment D §7.2.2): AES-CBC of sixteen 0x01 bytes, first 3.</summary>
    public static byte[] KcvAes(byte[] key)
    {
        Span<byte> ones = stackalloc byte[16];
        ones.Fill(0x01);
        return AesCbc(ones.ToArray(), key, new byte[16])[..3];
    }

    /// <summary>KCV variant over 0x00 bytes (some vendors).</summary>
    public static byte[] KcvAes0(byte[] key) => AesCbc(new byte[16], key, new byte[16])[..3];

    public static byte[] Kcv3Des(byte[] key) => Des3Ecb(new byte[8], key)[..3];

    /// <summary>RSA signature over the data-to-be-signed (GP B.3): SHA1withRSA for 1024-bit keys,
    /// RSASSA-PSS/SHA-256 above. Used for DM tokens and RSA DAP.</summary>
    public static byte[] RsaSign(RSA key, byte[] dtbs) => key.KeySize == 1024
        ? key.SignData(dtbs, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1)
        : key.SignData(dtbs, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    /// <summary>ECDSA DAP signature (GP B.4.3) as raw R‖S; SHA-384 for components &gt; 32 bytes, else SHA-256.</summary>
    public static byte[] EcdsaSignToRs(ECDsa key, byte[] dtbs)
    {
        var componentLength = (key.KeySize + 7) / 8;
        var hash = componentLength > 32 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
        return key.SignData(dtbs, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <summary>Expands/truncates a key to a DES (8) or 3DES (24, as K1‖K2‖K1) key, zero-padding short input.</summary>
    public static byte[] ResizeDes(ReadOnlySpan<byte> key, int length)
    {
        switch (length)
        {
            case 24:
                var k24 = new byte[24];
                key[..Math.Min(16, key.Length)].CopyTo(k24);
                key[..Math.Min(8, key.Length)].CopyTo(k24.AsSpan(16));
                return k24;
            case 8:
                var k8 = new byte[8];
                key[..Math.Min(8, key.Length)].CopyTo(k8);
                return k8;
            default:
                throw new ArgumentException($"Invalid DES key length: {length}", nameof(length));
        }
    }
}
