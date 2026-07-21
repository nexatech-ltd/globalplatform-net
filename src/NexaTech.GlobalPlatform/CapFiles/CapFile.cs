// Ported from pro.javacard.CAPFile (martinpaljak/capfile) — © 2018 Martin Paljak, MIT.
// (Loosely based on code from GlobalPlatformPro, originally from GPJ.)
// The manifest/applet.xml metadata parsing is omitted; only the data needed to LOAD a package
// (package/applet AIDs, component code, load-file-data-block hash) is ported.
using System.IO.Compression;
using System.Security.Cryptography;

namespace NexaTech.GlobalPlatform.CapFiles;

/// <summary>
/// Parses a CAP file (JavaCard 2.2 VM Specification, chapter 6). CAP files are small, so the whole
/// archive is held in memory as raw ZIP entries.
/// </summary>
public sealed class CapFile
{
    // JCVM 2.2 §6.1 — components are concatenated in this order to form the Load File Data Block.
    private static readonly string[] ComponentNames =
    [
        "Header", "Directory", "Import", "Applet", "Class", "Method", "StaticField", "Export",
        "ConstantPool", "RefLocation", "Descriptor", "Debug",
    ];

    private readonly Dictionary<string, byte[]> _entries;
    private readonly Dictionary<Aid, string?> _applets = [];
    private readonly List<CapPackage> _imports = [];
    private readonly CapPackage _package;
    private readonly byte _flags;
    private readonly string _capVersion;

    private CapFile(Stream input)
    {
        _entries = ReadEntries(input);

        // Package name comes from the "…/javacard/Header.cap" entry path (failsafe for 2.1.x too).
        string? pkgName = null;
        foreach (var name in _entries.Keys)
        {
            if (name.EndsWith("Header.cap", StringComparison.Ordinal))
            {
                pkgName = JcDirToPkg(name);
                break;
            }
        }
        if (pkgName is null)
        {
            throw new InvalidOperationException("Could not figure out the package name of the applet.");
        }

        // Header component — JCVM 2.2 §6.3 offsets.
        var header = _entries[PkgToJcDir(pkgName) + "Header.cap"];
        _capVersion = $"{header[8]}.{header[7]}";
        _flags = header[9];
        _package = new CapPackage(new Aid(header.AsSpan(13, header[12])), header[11], header[10], pkgName);

        // Applet component — JCVM 2.2 §6.5 offsets.
        var applet = GetComponent("Applet");
        if (applet is not null)
        {
            var offset = 4;
            for (var j = 0; j < (applet[3] & 0xFF); j++)
            {
                int len = applet[offset++];
                var appaid = new Aid(applet.AsSpan(offset, len));
                _applets.TryAdd(appaid, null);
                offset += len + 2; // skip install_method_offset
            }
        }

        // Import component.
        var imports = GetComponent("Import");
        if (imports is not null)
        {
            var offset = 4;
            for (var j = 0; j < (imports[3] & 0xFF); j++)
            {
                var aid = new Aid(imports.AsSpan(offset + 3, imports[offset + 2]));
                _imports.Add(new CapPackage(aid, imports[offset + 1], imports[offset]));
                offset += imports[offset + 2] + 3;
            }
        }
    }

    public static CapFile FromStream(Stream input) => new(input);

    public static CapFile FromBytes(ReadOnlySpan<byte> bytes)
    {
        using var ms = new MemoryStream(bytes.ToArray(), writable: false);
        return new CapFile(ms);
    }

    public static CapFile FromFile(string path)
    {
        using var fs = File.OpenRead(path);
        return new CapFile(fs);
    }

    public string CapVersion => _capVersion;

    public Aid PackageAid => _package.Aid;

    public string PackageName => _package.Name ?? throw new InvalidOperationException("No package name");

    public IReadOnlyList<Aid> AppletAids => [.. _applets.Keys];

    public IReadOnlyList<CapPackage> Imports => _imports;

    public IReadOnlyDictionary<Aid, string?> Applets => _applets;

    /// <summary>CAP file package flags (Table 6-3): integers / exports / applets.</summary>
    public IReadOnlyList<string> Flags
    {
        get
        {
            var result = new List<string>();
            if ((_flags & 0x01) != 0) result.Add("integers");
            if ((_flags & 0x02) != 0) result.Add("exports");
            if ((_flags & 0x04) != 0) result.Add("applets");
            return result;
        }
    }

    /// <summary>The Load File Data Block: components concatenated in canonical order (no Debug/Descriptor).</summary>
    public byte[] GetCode() => GetCode(includeDebug: false);

    public byte[] GetCode(bool includeDebug)
    {
        using var buffer = new MemoryStream();
        foreach (var name in ComponentNames)
        {
            var component = GetComponent(name);
            if (component is null)
            {
                continue;
            }
            if (!includeDebug && (name is "Debug" or "Descriptor"))
            {
                continue;
            }
            buffer.Write(component);
        }
        return buffer.ToArray();
    }

    /// <summary>The hash of the Load File Data Block, used for the INSTALL[for load] hash field and DAP.</summary>
    public byte[] GetLoadFileDataHash(HashAlgorithmName hash)
    {
        using var algorithm = IncrementalHash.CreateHash(hash);
        algorithm.AppendData(GetCode());
        return algorithm.GetHashAndReset();
    }

    private byte[]? GetComponent(string name) =>
        _entries.GetValueOrDefault(PkgToJcDir(PackageName) + name + ".cap");

    private static Dictionary<string, byte[]> ReadEntries(Stream input)
    {
        var result = new Dictionary<string, byte[]>();
        using var zip = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true);
        foreach (var entry in zip.Entries)
        {
            using var entryStream = entry.Open();
            using var ms = new MemoryStream();
            entryStream.CopyTo(ms);
            result[entry.FullName] = ms.ToArray();
        }
        return result;
    }

    private static string PkgToJcDir(string pkgName) => pkgName.Replace('.', '/') + "/javacard/";

    private static string JcDirToPkg(string jcDir) =>
        jcDir[..jcDir.LastIndexOf("/javacard/", StringComparison.Ordinal)].Replace('/', '.');
}
