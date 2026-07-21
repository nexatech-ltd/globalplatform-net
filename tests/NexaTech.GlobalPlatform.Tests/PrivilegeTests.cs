using NexaTech.GlobalPlatform.Data;

namespace NexaTech.GlobalPlatform.Tests;

// Ported from GlobalPlatformPro TestParseTags.testPrivileges.
public class PrivilegeTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void Parse_ThreePrivilegeField_RoundTrips()
    {
        var v = Hex("80C000");
        var privileges = Privileges.Parse(v, 1, 3);

        Assert.Equal(3, privileges.Count);
        Assert.Contains(Privilege.AuthorizedManagement, privileges);
        Assert.Contains(Privilege.SecurityDomain, privileges);
        Assert.Contains(Privilege.TrustedPath, privileges);
        Assert.Equal(v, Privileges.Encode(privileges, 3));
    }

    [Fact]
    public void Parse_ThirteenPrivilegeField_RoundTrips()
    {
        var v = Hex("9EFE80");
        var privileges = Privileges.Parse(v, 1, 3);

        Assert.Equal(13, privileges.Count);
        Assert.Equal(v, Privileges.Encode(privileges, 3));
    }

    [Fact]
    public void Parse_InvalidLength_Throws()
    {
        Assert.IsType<ArgumentException>(Record.Exception(() => Privileges.Parse(Hex("80C0"), 1, 3)));
    }

    [Fact]
    public void Parse_RfuBitsSet_Throws()
    {
        Assert.IsType<ArgumentException>(Record.Exception(() => Privileges.Parse(Hex("000007"), 1, 3)));
    }

    [Fact]
    public void Parse_SingleByteField_FindsSecurityDomain()
    {
        var privileges = Privileges.Parse(Hex("80"), 1, 3);

        Assert.Contains(Privilege.SecurityDomain, privileges);
    }
}
