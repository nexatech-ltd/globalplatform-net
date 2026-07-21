// Ported from pro.javacard.AID (martinpaljak/capfile) — © 2018 Martin Paljak, MIT.
using System.Diagnostics.CodeAnalysis;

namespace NexaTech.GlobalPlatform;

/// <summary>
/// An ISO 7816 application identifier (5–16 bytes). Immutable value type with content equality,
/// so it works as a dictionary key (e.g. the applet map in <see cref="CapFiles.CapFile"/>).
/// </summary>
public readonly struct Aid : IEquatable<Aid>
{
    private readonly byte[] _bytes;

    public Aid(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is < 5 or > 16)
        {
            throw new ArgumentException($"AID must be between 5 and 16 bytes: {bytes.Length}", nameof(bytes));
        }
        _bytes = bytes.ToArray();
    }

    public Aid(string hex) : this(Convert.FromHexString(hex)) { }

    public static Aid Parse(string hex) => new(hex);

    public int Length => _bytes.Length;

    public ReadOnlySpan<byte> Span => _bytes;

    public byte[] ToArray() => (byte[])_bytes.Clone();

    public override string ToString() => _bytes is null ? "" : Convert.ToHexString(_bytes);

    public bool Equals(Aid other) => _bytes.AsSpan().SequenceEqual(other._bytes);

    public override bool Equals([NotNullWhen(true)] object? obj) => obj is Aid other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }

    public static bool operator ==(Aid left, Aid right) => left.Equals(right);
    public static bool operator !=(Aid left, Aid right) => !left.Equals(right);
}
