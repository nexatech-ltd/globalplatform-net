using NexaTech.GlobalPlatform;

namespace NexaTech.GlobalPlatform.Tests;

public class AidTests
{
    [Fact]
    public void Constructor_AcceptsFiveToSixteenBytes()
    {
        Assert.Equal("A0000000030000", new Aid("A0000000030000").ToString());
        Assert.Equal(7, new Aid("A0000000030000").Length);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(17)]
    public void Constructor_RejectsOutOfRangeLengths(int length)
    {
        Assert.IsType<ArgumentException>(Record.Exception(() => new Aid(new byte[length])));
    }

    [Fact]
    public void Equality_IsByContent()
    {
        Assert.Equal(new Aid("F04F4D4E49430101"), new Aid("F04F4D4E49430101"));
        Assert.NotEqual(new Aid("F04F4D4E49430101"), new Aid("F04F4D4E494301"));
        Assert.True(new Aid("A0000000030000") == new Aid("A0000000030000"));
    }

    [Fact]
    public void WorksAsDictionaryKey()
    {
        var map = new Dictionary<Aid, string> { [new Aid("F04F4D4E49430101")] = "omnicard" };

        Assert.Equal("omnicard", map[new Aid("F04F4D4E49430101")]);
    }
}
