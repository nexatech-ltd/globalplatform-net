using System.Formats.Asn1;
using NexaTech.GlobalPlatform.Tlv;

namespace NexaTech.GlobalPlatform.Tests;

public class BerTlvReaderTests
{
    // Real responses captured from a FEITIAN A40CR on the OMNIKEY 5122 (same as ApduParserTests),
    // status words stripped.
    private const string SelectIsdFci =
        "6F5C8408A000000003000000A550734A06072A864886FC6B01600C060A2A864886FC6B02020101630906072A864886FC6B03" +
        "640B06092A864886FC6B040255650B06092B8510864864020103660C060A2B060104012A026E01029F6501FF";
    private const string CplcTlv =
        "9F7F2A4090779486AA1222000105581204B005091B4090609786AA609786AA6097000000000000000000000000";

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void ReadNext_ParsesFciTemplate()
    {
        var reader = new BerTlvReader(Hex(SelectIsdFci));
        var fci = reader.ReadNext();

        Assert.Equal(GpTags.FciTemplate, fci.Tag);
        Assert.True(fci.IsConstructed);
        Assert.Equal(0x5C, fci.Value.Length);
        Assert.False(reader.HasData);
    }

    [Fact]
    public void ReadNext_ParsesMultiByteCplcTag()
    {
        var reader = new BerTlvReader(Hex(CplcTlv));
        var cplc = reader.ReadNext();

        Assert.Equal(GpTags.Cplc, cplc.Tag);
        Assert.False(cplc.IsConstructed);
        Assert.Equal(42, cplc.Value.Length);
        Assert.Equal(Hex("4090"), cplc.Value[..2].ToArray()); // IC Fabricator
    }

    [Fact]
    public void EnumerateChildren_ListsFciChildren()
    {
        var reader = new BerTlvReader(Hex(SelectIsdFci));
        var fci = reader.ReadNext();

        var tags = new List<uint>();
        foreach (var child in fci.EnumerateChildren())
        {
            tags.Add(child.Tag);
        }

        Assert.Equal([GpTags.ApplicationAid, GpTags.ProprietaryData], tags);
    }

    [Fact]
    public void TryFindTag_FindsAidInsideFci()
    {
        Assert.True(BerTlvReader.TryFindTag(Hex(SelectIsdFci), GpTags.ApplicationAid, out var aid));
        Assert.Equal(Hex("A000000003000000"), aid.ToArray());
    }

    [Fact]
    public void TryFindTag_FindsMultiByteTagThreeLevelsDeep()
    {
        // 9F65 sits inside 6F → A5.
        Assert.True(BerTlvReader.TryFindTag(Hex(SelectIsdFci), 0x9F65, out var value));
        Assert.Equal([0xFF], value.ToArray());
    }

    [Fact]
    public void TryFindTag_FindsOidFourLevelsDeep()
    {
        // First 06 in document order lives inside 6F → A5 → 73.
        Assert.True(BerTlvReader.TryFindTag(Hex(SelectIsdFci), 0x06, out var oid));
        Assert.Equal(Hex("2A864886FC6B01"), oid.ToArray());
    }

    [Fact]
    public void TryFindTag_ReturnsFalseWhenAbsent()
    {
        Assert.False(BerTlvReader.TryFindTag(Hex(SelectIsdFci), 0x5F2D, out _));
    }

    [Fact]
    public void FindTag_ThrowsWhenAbsent()
    {
        static void Act() => BerTlvReader.FindTag(Hex("6F00"), 0x84);

        Assert.IsType<TlvException>(Record.Exception(Act));
    }

    [Fact]
    public void TryFindChild_SearchesOneLevelOnly()
    {
        var reader = new BerTlvReader(Hex(SelectIsdFci));
        var fci = reader.ReadNext();

        Assert.True(fci.TryFindChild(GpTags.ProprietaryData, out var proprietary));
        Assert.True(proprietary.IsConstructed);
        Assert.False(fci.TryFindChild(0x9F65, out _)); // grandchild, not child
    }

    [Fact]
    public void AsByte_ReadsSingleByteValue()
    {
        var reader = new BerTlvReader(Hex("9F6501FF"));

        Assert.Equal(0xFF, reader.ReadNext().AsByte());
    }

    [Fact]
    public void AsUInt16BigEndian_ReadsTwoByteValue()
    {
        var reader = new BerTlvReader(Hex("9F70020F01"));

        Assert.Equal(0x0F01, reader.ReadNext().AsUInt16BigEndian());
    }

    [Fact]
    public void AsByte_WrongLength_Throws()
    {
        static void Act() => new BerTlvReader(Hex("9F6502FFFF")).ReadNext().AsByte();

        Assert.IsType<TlvException>(Record.Exception(Act));
    }

    [Fact]
    public void ReadNext_ParsesLongForm81Length()
    {
        var value = new byte[0x80];
        value.AsSpan().Fill(0xAB);
        var data = (byte[])[0xC4, 0x81, 0x80, .. value];

        var reader = new BerTlvReader(data);
        var tlv = reader.ReadNext();

        Assert.Equal(GpTags.LoadFileDataBlock, tlv.Tag);
        Assert.Equal(0x80, tlv.Value.Length);
        Assert.Equal(0xAB, tlv.Value[^1]);
    }

    [Fact]
    public void ReadNext_ParsesLongForm82Length()
    {
        var value = new byte[300];
        value.AsSpan().Fill(0xCD);
        var data = (byte[])[0xC4, 0x82, 0x01, 0x2C, .. value];

        var reader = new BerTlvReader(data);
        var tlv = reader.ReadNext();

        Assert.Equal(300, tlv.Value.Length);
    }

    [Theory]
    [InlineData("30800000", "indefinite")]        // indefinite length
    [InlineData("C483010000", "3-byte length")]   // length-of-length 3
    [InlineData("8405AABB", "truncated value")]   // declares 5 bytes, has 2
    [InlineData("9F", "truncated tag")]           // continuation byte missing
    [InlineData("9FFFFFFFFF00", "tag too long")]  // never-ending tag continuation
    [InlineData("84", "missing length")]          // tag without length byte
    public void ReadNext_MalformedInput_Throws(string hex, string reason)
    {
        void Act() => new BerTlvReader(Hex(hex)).ReadNext();

        Assert.True(Record.Exception(Act) is TlvException, reason);
    }

    [Fact]
    public void TryReadNext_MalformedInput_ReturnsFalseInsteadOfThrowing()
    {
        var reader = new BerTlvReader(Hex("8405AABB"));

        Assert.False(reader.TryReadNext(out _));
    }

    [Fact]
    public void TryReadNext_ChildOverrunningParent_StopsCleanly()
    {
        // Outer A5 holds 3 bytes: an inner 84 that claims 5 — the child must not escape the parent.
        var reader = new BerTlvReader(Hex("A5038405AA"));
        var outer = reader.ReadNext();

        var children = outer.EnumerateChildren();
        Assert.False(children.TryReadNext(out _));
        Assert.False(BerTlvReader.TryFindTag(Hex("A5038405AA"), 0x84, out _));
    }

    [Fact]
    public void EmptyInput_HasNoDataAndNoElements()
    {
        var reader = new BerTlvReader([]);

        Assert.False(reader.HasData);
        Assert.False(reader.TryReadNext(out _));
    }

    [Theory]
    [InlineData(SelectIsdFci)]
    [InlineData(CplcTlv)]
    public void ReadNext_AgreesWithBclAsnDecoder(string hex)
    {
        // Cross-check our tag/length decoding against System.Formats.Asn1 on the same bytes.
        var data = Hex(hex);
        AsnDecoder.ReadEncodedValue(
            data, AsnEncodingRules.BER, out var contentOffset, out var contentLength, out var consumed);

        var reader = new BerTlvReader(data);
        var tlv = reader.ReadNext();

        Assert.Equal(data.AsSpan(contentOffset, contentLength).ToArray(), tlv.Value.ToArray());
        Assert.Equal(data.Length == consumed, !reader.HasData);
    }
}
