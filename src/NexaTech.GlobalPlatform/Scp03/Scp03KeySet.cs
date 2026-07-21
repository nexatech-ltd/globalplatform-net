using System.Security.Cryptography;

namespace NexaTech.GlobalPlatform.Scp03;

/// <summary>
/// The static ENC/MAC/DEK key triplet of a security domain (AES-128/192/256). Keys are copied
/// into pinned arrays so the GC never relocates them and <see cref="Dispose"/> genuinely erases
/// the only copy this class holds. Callers own the erasure of the spans they pass in.
/// </summary>
public sealed class Scp03KeySet : IDisposable
{
    private readonly byte[] _enc;
    private readonly byte[] _mac;
    private readonly byte[] _dek;
    private bool _disposed;

    public Scp03KeySet(ReadOnlySpan<byte> enc, ReadOnlySpan<byte> mac, ReadOnlySpan<byte> dek)
    {
        if (enc.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException($"SCP03 keys must be 16/24/32 bytes (AES), got {enc.Length}.", nameof(enc));
        }
        if (mac.Length != enc.Length || dek.Length != enc.Length)
        {
            throw new ArgumentException("ENC, MAC and DEK keys must all have the same length.");
        }
        _enc = CopyPinned(enc);
        _mac = CopyPinned(mac);
        _dek = CopyPinned(dek);
    }

    /// <summary>The common test-card pattern: one key value for all three slots.</summary>
    public static Scp03KeySet FromSingleKey(ReadOnlySpan<byte> key) => new(key, key, key);

    public int KeySizeBytes => _enc.Length;

    internal ReadOnlySpan<byte> Enc => Access(_enc);
    internal ReadOnlySpan<byte> Mac => Access(_mac);
    internal ReadOnlySpan<byte> Dek => Access(_dek);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        CryptographicOperations.ZeroMemory(_enc);
        CryptographicOperations.ZeroMemory(_mac);
        CryptographicOperations.ZeroMemory(_dek);
    }

    private static byte[] CopyPinned(ReadOnlySpan<byte> key)
    {
        var pinned = GC.AllocateArray<byte>(key.Length, pinned: true);
        key.CopyTo(pinned);
        return pinned;
    }

    private ReadOnlySpan<byte> Access(byte[] key)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return key;
    }
}
