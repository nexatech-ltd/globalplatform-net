// Ported from pro.javacard.gp.data.Data — © 2025 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Emv;

/// <summary>Interfaces for defining EMV (and other) data structures.</summary>
public static class Data
{
    /// <summary>The basic identifier for a data unit.</summary>
    public interface IDataUnit;

    /// <summary>Something with a name (e.g. DGI8002).</summary>
    public interface INamed
    {
        string Name { get; }
    }

    /// <summary>Named, with a human description.</summary>
    public interface IDescribed : INamed
    {
        string Description => $"({Name} ?)";
    }

    /// <summary>Described, with an optional documentation reference.</summary>
    public interface IDocumented : IDescribed
    {
        string? Documentation => null;
    }
}
