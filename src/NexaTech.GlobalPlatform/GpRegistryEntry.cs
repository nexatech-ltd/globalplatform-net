// Ported from pro.javacard.gp.GPRegistryEntry — © 2015-2017 Martin Paljak, LGPL-3.0-or-later.
using NexaTech.GlobalPlatform.Data;

namespace NexaTech.GlobalPlatform;

public enum GpKind
{
    Isd,
    App,
    Ssd,
    Pkg,
}

// GP 2.2.1 Table 11-4 (exact match)
public enum IsdLifeCycle : byte
{
    OpReady = 0x01,
    Initialized = 0x07,
    Secured = 0x0F,
    CardLocked = 0x7F,
    Terminated = 0xFF,
}

/// <summary>One entry of the on-card registry (a domain, application, or load file/package).</summary>
public sealed class GpRegistryEntry : IEquatable<GpRegistryEntry>
{
    public Aid Aid { get; internal set; }
    public byte LifeCycle { get; internal set; }
    public GpKind Kind { get; internal set; }
    public Aid? Domain { get; internal set; }
    public Aid? LoadFile { get; internal set; }
    public byte[]? Version { get; internal set; }

    private readonly HashSet<Privilege> _privileges = [];
    private readonly List<Aid> _modules = [];
    internal readonly HashSet<int> ImplicitContact = [];
    internal readonly HashSet<int> ImplicitContactless = [];

    public IReadOnlySet<Privilege> Privileges => _privileges;
    public IReadOnlyList<Aid> Modules => _modules;
    public IReadOnlySet<int> ImplicitlySelectedContact => ImplicitContact;
    public IReadOnlySet<int> ImplicitlySelectedContactless => ImplicitContactless;

    internal void SetPrivileges(IEnumerable<Privilege> privileges) => _privileges.UnionWith(privileges);
    internal void AddModule(Aid aid) => _modules.Add(aid);

    public bool HasPrivilege(Privilege p) => _privileges.Contains(p);
    public bool IsPackage => Kind == GpKind.Pkg;
    public bool IsApplet => Kind == GpKind.App;
    public bool IsDomain => Kind is GpKind.Ssd or GpKind.Isd;

    public string VersionString => Version switch
    {
        null => "<null>",
        [var major, var minor] => $"{major}.{minor}",
        _ => $"<unknown format {Convert.ToHexString(Version)}>",
    };

    /// <summary>Resolves the ISD life-cycle enum (valid only when <see cref="Kind"/> is ISD).</summary>
    public IsdLifeCycle AsIsdLifeCycle() => Enum.IsDefined((IsdLifeCycle)LifeCycle)
        ? (IsdLifeCycle)LifeCycle
        : throw new ArgumentException($"Unknown ISD life cycle 0x{LifeCycle:X2}");

    public string LifeCycleString => Kind switch
    {
        GpKind.Isd => AsIsdLifeCycle().ToString(),
        GpKind.Ssd => SsdLifeCycle(LifeCycle),
        GpKind.Pkg => PkgLifeCycle(LifeCycle),
        _ => AppLifeCycle(LifeCycle),
    };

    // GP 2.2.1 Table 11-5
    private static string SsdLifeCycle(byte v) => v switch
    {
        0x03 => "INSTALLED",
        0x07 => "SELECTABLE",
        0x0F => "PERSONALIZED",
        _ when (v & 0x83) == 0x83 => "LOCKED",
        _ => throw new ArgumentException($"Unknown SSD life cycle 0x{v:X2}"),
    };

    private static string AppLifeCycle(byte v) => v switch
    {
        0x03 => "INSTALLED",
        _ when (v & 0x83) == 0x83 => "LOCKED",
        _ when v <= 0x7F => "SELECTABLE",
        _ => throw new ArgumentException($"Unknown application life cycle 0x{v:X2}"),
    };

    // GP 2.2.1 Table 11-3
    private static string PkgLifeCycle(byte v) => v switch
    {
        0x01 => "LOADED",
        0x00 => "LOGICALLY_DELETED",
        _ => throw new ArgumentException($"Unknown package life cycle 0x{v:X2}"),
    };

    public bool Equals(GpRegistryEntry? other) => other is not null && Kind == other.Kind && Aid == other.Aid;
    public override bool Equals(object? obj) => Equals(obj as GpRegistryEntry);
    public override int GetHashCode() => HashCode.Combine(Aid, Kind);

    public override string ToString() => $"{Kind}: {Aid}, {LifeCycleString}";
}
