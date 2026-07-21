// Ported from pro.javacard.gp.emv.DGI — © 2025 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Emv;

/// <summary>A described Data Grouping Identifier and the elements packed into its value.</summary>
public sealed record Dgi(int Tag, string Description, IReadOnlyList<Dgi.DgiElement> Elements) : Data.IDescribed
{
    public string Name => $"DGI{Tag:X4}";

    public static Dgi Of(int tag, string description, params DgiElement[] elements) =>
        new(tag, description, elements);

    public static DgiElement With(Data.IDataUnit element, ByteRangeLocation location) => new(element, location);

    /// <summary>Splits a DGI value blob into its named elements by their byte ranges.</summary>
    public static Dictionary<Data.IDataUnit, byte[]> Parse(Dgi dgi, byte[] blob)
    {
        var result = new Dictionary<Data.IDataUnit, byte[]>();
        foreach (var e in dgi.Elements)
        {
            result[e.Element] = ByteRangeLocation.Extract(blob, e.Location);
        }
        return result;
    }

    public sealed record DgiElement(Data.IDataUnit Element, ByteRangeLocation Location);
}
