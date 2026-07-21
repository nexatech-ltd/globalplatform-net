// Ported from pro.javacard.CAPPackage (martinpaljak/capfile) — © 2018 Martin Paljak, MIT.
using System.Diagnostics.CodeAnalysis;

namespace NexaTech.GlobalPlatform.CapFiles;

/// <summary>A JavaCard package reference (AID + version) from a CAP file's header or import list.</summary>
public sealed class CapPackage(Aid aid, int major, int minor, string? name = null) : IEquatable<CapPackage>
{
    public Aid Aid { get; } = aid;
    public int Major { get; } = major;
    public int Minor { get; } = minor;
    public string? Name { get; } = name;

    public string VersionString => $"{Major}.{Minor}";

    public bool Equals(CapPackage? other) =>
        other is not null && Aid == other.Aid && Major == other.Major && Minor == other.Minor;

    public override bool Equals([NotNullWhen(true)] object? obj) => Equals(obj as CapPackage);

    public override int GetHashCode() => HashCode.Combine(Aid, Major, Minor);

    public override string ToString() =>
        $"{Aid} v{Major}.{Minor} {Name ?? WellKnownAids.GetName(Aid) ?? "(unknown)"}";
}
