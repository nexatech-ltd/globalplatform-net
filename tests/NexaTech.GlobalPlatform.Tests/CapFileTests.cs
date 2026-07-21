using System.IO.Compression;
using System.Security.Cryptography;
using NexaTech.GlobalPlatform;
using NexaTech.GlobalPlatform.CapFiles;

namespace NexaTech.GlobalPlatform.Tests;

public class CapFileTests
{
    // OmniCard package/applet AIDs from PROVISIONING_VIA_PRINTER.md.
    private static readonly byte[] Header =
    [
        0x01, 0x00, 0x14,             // tag, size
        0xDE, 0xCA, 0xFF, 0xED,       // magic
        0x00, 0x02,                   // CAP minor, major -> "2.0"
        0x05,                         // flags: integers | applets
        0x01, 0x01,                   // package minor, major
        0x07,                         // package AID length
        0xF0, 0x4F, 0x4D, 0x4E, 0x49, 0x43, 0x01, // package AID F04F4D4E494301
    ];

    private static readonly byte[] Import =
    [
        0x04, 0x00, 0x0B, // tag, size
        0x01,             // import count
        0x04, 0x01, 0x07, // minor, major, AID length
        0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01, // javacard.framework A0000000620101
    ];

    private static readonly byte[] Applet =
    [
        0x03, 0x00, 0x0D, // tag, size
        0x01,             // applet count
        0x08,             // applet AID length
        0xF0, 0x4F, 0x4D, 0x4E, 0x49, 0x43, 0x01, 0x01, // applet AID F04F4D4E49430101
        0x00, 0x00,       // install_method_offset
    ];

    private static byte[] BuildCap()
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            void Add(string name, byte[] data)
            {
                var entry = zip.CreateEntry("pkg/javacard/" + name);
                using var s = entry.Open();
                s.Write(data);
            }
            Add("Header.cap", Header);
            Add("Import.cap", Import);
            Add("Applet.cap", Applet);
        }
        return ms.ToArray();
    }

    [Fact]
    public void FromBytes_ParsesPackageAndAppletAids()
    {
        var cap = CapFile.FromBytes(BuildCap());

        Assert.Equal(new Aid("F04F4D4E494301"), cap.PackageAid);
        Assert.Equal("pkg", cap.PackageName);
        Assert.Equal("2.0", cap.CapVersion);
        Assert.Contains(new Aid("F04F4D4E49430101"), cap.AppletAids);
    }

    [Fact]
    public void FromBytes_ParsesImportsAndFlags()
    {
        var cap = CapFile.FromBytes(BuildCap());

        Assert.Contains("integers", cap.Flags);
        Assert.Contains("applets", cap.Flags);
        Assert.DoesNotContain("exports", cap.Flags);
        var import = Assert.Single(cap.Imports);
        Assert.Equal(new Aid("A0000000620101"), import.Aid);
    }

    [Fact]
    public void GetCode_ConcatenatesComponentsInCanonicalOrder()
    {
        var cap = CapFile.FromBytes(BuildCap());

        // Canonical order is Header, Directory, Import, Applet, ... — Directory is absent here.
        byte[] expected = [.. Header, .. Import, .. Applet];
        Assert.Equal(expected, cap.GetCode());
    }

    [Fact]
    public void GetLoadFileDataHash_MatchesSha256OfCode()
    {
        var cap = CapFile.FromBytes(BuildCap());
        byte[] code = [.. Header, .. Import, .. Applet];

        Assert.Equal(SHA256.HashData(code), cap.GetLoadFileDataHash(HashAlgorithmName.SHA256));
    }
}
