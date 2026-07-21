using NexaTech.GlobalPlatform.Scp03;

namespace NexaTech.GlobalPlatform.Tests;

public class Scp03KeySetTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void FromSingleKey_CopiesKeyIntoAllThreeSlots()
    {
        var key = Hex("1D72CD9283FD55162722C6BEAA4DC187");
        using var keys = Scp03KeySet.FromSingleKey(key);

        Assert.Equal(16, keys.KeySizeBytes);
        Assert.Equal(key, keys.Enc.ToArray());
        Assert.Equal(key, keys.Mac.ToArray());
        Assert.Equal(key, keys.Dek.ToArray());
    }

    [Fact]
    public void Constructor_CopiesInput_LaterMutationDoesNotLeakIn()
    {
        var key = Hex("1D72CD9283FD55162722C6BEAA4DC187");
        using var keys = Scp03KeySet.FromSingleKey(key);
        key.AsSpan().Clear();

        Assert.NotEqual(key, keys.Enc.ToArray());
    }

    [Fact]
    public void Constructor_RejectsNonAesKeySize()
    {
        static void Act() => Scp03KeySet.FromSingleKey(new byte[10]);

        Assert.IsType<ArgumentException>(Record.Exception(Act));
    }

    [Fact]
    public void Constructor_RejectsMismatchedKeyLengths()
    {
        static void Act() => new Scp03KeySet(new byte[16], new byte[16], new byte[32]);

        Assert.IsType<ArgumentException>(Record.Exception(Act));
    }

    [Fact]
    public void Dispose_ZeroizesAndBlocksAccess()
    {
        var keys = Scp03KeySet.FromSingleKey(Hex("1D72CD9283FD55162722C6BEAA4DC187"));
        keys.Dispose();

        static void Act(Scp03KeySet keys) => _ = keys.Enc;

        Assert.IsType<ObjectDisposedException>(Record.Exception(() => Act(keys)));
    }
}
