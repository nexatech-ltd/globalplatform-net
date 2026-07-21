using NexaTech.GlobalPlatform;

namespace NexaTech.GlobalPlatform.Tests;

public class StatusWordTests
{
    [Theory]
    [InlineData((ushort)0x6100, StatusWord.ResponseBytesAvailable)]
    [InlineData((ushort)0x6110, StatusWord.ResponseBytesAvailable)]
    [InlineData((ushort)0x61FF, StatusWord.ResponseBytesAvailable)]
    [InlineData((ushort)0x6C00, StatusWord.WrongLe)]
    [InlineData((ushort)0x6C2A, StatusWord.WrongLe)]
    public void ToStatusWord_CollapsesMaskedFamilies(ushort raw, StatusWord expected)
    {
        Assert.Equal(expected, raw.ToStatusWord());
    }

    [Theory]
    [InlineData((ushort)0x9000, StatusWord.Success)]
    [InlineData((ushort)0x6A82, StatusWord.AppletOrFileNotFound)]
    [InlineData((ushort)0x6300, StatusWord.AuthenticationFailed)]
    [InlineData((ushort)0x6E00, StatusWord.ClassNotSupported)]
    public void ToStatusWord_PassesExactValuesThrough(ushort raw, StatusWord expected)
    {
        Assert.Equal(expected, raw.ToStatusWord());
    }

    [Fact]
    public void IsSuccess_OnlyFor9000()
    {
        Assert.True(StatusWord.Success.IsSuccess());
        Assert.False(StatusWord.AuthenticationFailed.IsSuccess());
    }

    [Theory]
    [InlineData((ushort)0x6283, true)]  // 62xx warning family
    [InlineData((ushort)0x6300, true)]  // 63xx warning family
    [InlineData((ushort)0x63C2, true)]  // 63Cx PIN retry counter
    [InlineData((ushort)0x9000, false)]
    [InlineData((ushort)0x6A80, false)]
    public void IsWarning_MatchesIsoWarningFamilies(ushort raw, bool expected)
    {
        Assert.Equal(expected, raw.ToStatusWord().IsWarning());
    }

    [Fact]
    public void HasMoreData_OnlyFor61Family()
    {
        Assert.True(((ushort)0x6110).ToStatusWord().HasMoreData());
        Assert.False(StatusWord.Success.HasMoreData());
        Assert.False(((ushort)0x6C10).ToStatusWord().HasMoreData());
    }

    [Fact]
    public void Describe_CoversKnownAndUnknownValues()
    {
        Assert.Equal("success", StatusWord.Success.Describe());
        Assert.Equal("referenced data not found", StatusWord.ReferencedDataNotFound.Describe());
        Assert.Contains("0x1234", ((StatusWord)0x1234).Describe());
    }
}
