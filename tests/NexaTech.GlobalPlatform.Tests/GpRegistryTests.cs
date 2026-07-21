using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.Data;

namespace NexaTech.GlobalPlatform.Tests;

// Ported from GlobalPlatformPro TestParseTags (testParseISD / testParsePartialISD).
public class GpRegistryTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void ParseAndPopulate_Isd_ParsesAidPrivilegesAndLifecycle()
    {
        var data = Hex("E3144F07A00000015100009F700107C50180EA028000");
        var reg = new GpRegistry();
        reg.ParseAndPopulate(0x80, data, GpKind.Isd, GpCardProfile.Default);

        var isd = reg.GetIsd();
        Assert.NotNull(isd);
        Assert.Single(reg.AllAids);
        Assert.Equal(new Aid("A0000001510000"), isd!.Aid);
        Assert.Single(isd.Privileges);
        Assert.True(isd.HasPrivilege(Privilege.SecurityDomain));
        Assert.Equal(IsdLifeCycle.Initialized, isd.AsIsdLifeCycle());
    }

    [Fact]
    public void ParseAndPopulate_PartialIsd_ParsesLoadFileVersionDomainAndPrivileges()
    {
        var data = Hex(
            "E3464F08A0000000030000009F700101C5039EFE80CF0140CF0141CF0142CF0143CF0180CF0181CF0182CF0183" +
            "C40BD276000005AAFFCAFE0001CE020001CC08A000000003000000");
        var reg = new GpRegistry();
        reg.ParseAndPopulate(0x80, data, GpKind.Isd, GpCardProfile.Default);

        var isd = reg.GetIsd();
        Assert.NotNull(isd);
        Assert.Equal(new Aid("A000000003000000"), isd!.Aid);
        Assert.Equal(13, isd.Privileges.Count);
        Assert.Equal(new Aid("D276000005AAFFCAFE0001"), isd.LoadFile);
        Assert.Equal(new Aid("A000000003000000"), isd.Domain);
        Assert.Equal("0.1", isd.VersionString);
        Assert.Equal(4, isd.ImplicitlySelectedContact.Count);       // CF 40..43
        Assert.Equal(4, isd.ImplicitlySelectedContactless.Count);   // CF 80..83
    }
}
