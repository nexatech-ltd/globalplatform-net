// Ported from pro.javacard.gp.CPLC — © Martin Paljak, LGPL-3.0-or-later.
using System.Globalization;

namespace NexaTech.GlobalPlatform;

/// <summary>Card Production Life Cycle data (tag 9F7F), parsed into its fixed-length fields.</summary>
public sealed class Cplc
{
    /// <summary>CPLC fields in wire order, with their byte lengths.</summary>
    public enum Field
    {
        IcFabricator,
        IcType,
        OperatingSystemId,
        OperatingSystemReleaseDate,
        OperatingSystemReleaseLevel,
        IcFabricationDate,
        IcSerialNumber,
        IcBatchIdentifier,
        IcModuleFabricator,
        IcModulePackagingDate,
        IccManufacturer,
        IcEmbeddingDate,
        IcPrePersonalizer,
        IcPrePersonalizationEquipmentDate,
        IcPrePersonalizationEquipmentId,
        IcPersonalizer,
        IcPersonalizationDate,
        IcPersonalizationEquipmentId,
    }

    private static int FieldLength(Field f) => f switch
    {
        Field.IcSerialNumber or Field.IcPrePersonalizationEquipmentId
            or Field.IcPersonalizationEquipmentId => 4,
        _ => 2,
    };

    private readonly Dictionary<Field, byte[]> _values = [];

    private Cplc(ReadOnlySpan<byte> data)
    {
        var offset = 0;
        foreach (Field f in Enum.GetValues<Field>())
        {
            var len = FieldLength(f);
            _values[f] = data.Slice(offset, len).ToArray();
            offset += len;
        }
    }

    public static Cplc FromBytes(ReadOnlySpan<byte> data)
    {
        if (data.Length < 0x2A)
        {
            throw new GpDataException($"Input can't be valid CPLC if length is only {data.Length:X2}", data);
        }
        // Strip the 9F 7F 2A tag/length if present.
        if (data is [0x9F, 0x7F, 0x2A, ..])
        {
            data = data[3..];
        }
        return new Cplc(data);
    }

    public byte[] Get(Field f) => (byte[])_values[f].Clone();

    public override string ToString() =>
        "[CPLC: " + string.Join(", ",
            Enum.GetValues<Field>().Select(f => $"{f}={Convert.ToHexString(_values[f])}")) + "]";

    /// <summary>
    /// Decodes a 2-byte CPLC date (Y DDD, relative to the 2010s/2020s decade) into a calendar date.
    /// <c>0x0000</c> and <c>0xFFFF</c> are not valid dates and return null.
    /// </summary>
    public static DateOnly? ToRelativeDate(ReadOnlySpan<byte> v, DateOnly now)
    {
        if ((v[0] == 0 && v[1] == 0) || (v[0] == 0xFF && v[1] == 0xFF))
        {
            return null;
        }
        var sv = Convert.ToHexString(v);
        if (!int.TryParse(sv.AsSpan(0, 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out var y) ||
            !int.TryParse(sv.AsSpan(1, 3), NumberStyles.Integer, CultureInfo.InvariantCulture, out var d))
        {
            return null;
        }
        var @base = 2020;
        if (y >= now.Year % 10 && d > now.DayOfYear)
        {
            @base = 2010;
        }
        var year = @base + y;
        if (d < 1 || d > (DateTime.IsLeapYear(year) ? 366 : 365))
        {
            return null;
        }
        return new DateOnly(year, 1, 1).AddDays(d - 1);
    }

    public static string ToDateFailsafe(ReadOnlySpan<byte> v, DateOnly now) =>
        ToRelativeDate(v, now)?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "invalid date format";

    public static byte[] DateToBytes(DateOnly d) =>
        Convert.FromHexString($"{d.Year - 2020:D1}{d.DayOfYear:D3}");
}
