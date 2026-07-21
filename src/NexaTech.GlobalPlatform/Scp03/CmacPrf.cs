using System.Security.Cryptography;
using Dorssel.Security.Cryptography;

namespace NexaTech.GlobalPlatform.Scp03;

/// <summary>
/// AES-CMAC (NIST SP 800-38B / RFC 4493) as SCP03 uses it. By default it delegates to the
/// Dorssel.Security.Cryptography.AesExtra package; if an acceleration layer registered a factory
/// via <see cref="GpAcceleration"/>, that engine is used instead. Output is identical either way
/// (validated by the NIST vectors in CmacPrfTests).
/// </summary>
internal sealed class CmacPrf : IDisposable
{
    public const int BlockSize = 16;

    private readonly IGpCmac _engine;

    public CmacPrf(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException($"AES-CMAC key must be 16/24/32 bytes, got {key.Length}.", nameof(key));
        }
        _engine = GpAcceleration.CmacFactory?.Invoke(key) ?? new DorsselCmac(key);
    }

    /// <summary>Writes the full 16-byte MAC of <paramref name="message"/> into <paramref name="mac"/>.</summary>
    public void Compute(ReadOnlySpan<byte> message, Span<byte> mac) => _engine.ComputeMac(message, mac);

    /// <summary>MAC over (prefix ‖ message) without a heap concatenation — SCP03 always MACs
    /// a 16-byte chaining value followed by the APDU or response.</summary>
    public void Compute(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, Span<byte> mac)
    {
        Span<byte> combined = stackalloc byte[prefix.Length + message.Length];
        prefix.CopyTo(combined);
        message.CopyTo(combined[prefix.Length..]);
        _engine.ComputeMac(combined, mac);
        CryptographicOperations.ZeroMemory(combined);
    }

    /// <summary>Fixed-time comparison against an expected (possibly truncated) MAC.</summary>
    public bool Verify(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, ReadOnlySpan<byte> expectedMac)
    {
        Span<byte> mac = stackalloc byte[BlockSize];
        Compute(prefix, message, mac);
        var equal = CryptographicOperations.FixedTimeEquals(mac[..expectedMac.Length], expectedMac);
        CryptographicOperations.ZeroMemory(mac);
        return equal;
    }

    public void Dispose() => _engine.Dispose();

    /// <summary>Default portable engine over the AesExtra package.</summary>
    private sealed class DorsselCmac : IGpCmac
    {
        private readonly AesCmac _cmac;

        public DorsselCmac(ReadOnlySpan<byte> key)
        {
            var keyCopy = key.ToArray();
            try
            {
                _cmac = new AesCmac(keyCopy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyCopy);
            }
        }

        public void ComputeMac(ReadOnlySpan<byte> message, Span<byte> mac)
        {
            if (!_cmac.TryComputeHash(message, mac, out var written) || written != BlockSize)
            {
                throw new CryptographicException("AES-CMAC computation failed.");
            }
        }

        public void Dispose() => _cmac.Dispose();
    }
}
