// Ported from pro.javacard.gp.GPCardProfile — © 2020 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform;

/// <summary>Per-device behaviour toggles for GET STATUS parsing and SSD parameter style.</summary>
public sealed class GpCardProfile
{
    public bool StatusUsesTags { get; private init; } = true;
    public bool ReportsModules { get; private init; } = true;
    public bool OldStyleSsdParameters { get; private init; }

    public static GpCardProfile Default => new();

    /// <summary>Legacy cards: GET STATUS without tags, no module reporting, old-style SSD params.</summary>
    public static GpCardProfile Old => new()
    {
        StatusUsesTags = false,
        ReportsModules = false,
        OldStyleSsdParameters = true,
    };

    public static GpCardProfile? FromName(string name) => name switch
    {
        "default" => Default,
        "old" => Old,
        _ => null,
    };
}
