namespace NexaTech.GlobalPlatform.Scp03;

/// <summary>
/// An AES-CMAC engine keyed at construction. This is the seam the (optional, external) CPU
/// acceleration layer plugs into — the clean library ships a portable default and never depends
/// on the accelerated implementation.
/// </summary>
public interface IGpCmac : IDisposable
{
    /// <summary>Writes the 16-byte AES-CMAC of <paramref name="message"/> into <paramref name="mac"/>.</summary>
    void ComputeMac(ReadOnlySpan<byte> message, Span<byte> mac);
}

/// <summary>
/// Registration point for a hardware-accelerated <see cref="IGpCmac"/>. Left unset, the library
/// uses its portable default. An acceleration assembly (NexaTech.GlobalPlatform.Acceleration)
/// assigns <see cref="CmacFactory"/> at startup, but only after its own known-answer self-test
/// passes — so a wrong or unsupported implementation can never silently produce bad MACs.
/// </summary>
public static class GpAcceleration
{
    public delegate IGpCmac CmacEngineFactory(ReadOnlySpan<byte> key);

    /// <summary>When set, <see cref="CmacPrf"/> builds its CMAC engine from this factory.</summary>
    public static CmacEngineFactory? CmacFactory { get; set; }
}
