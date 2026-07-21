// Ported from pro.javacard.gp.GPRegistry — © 2009 W. Mostowski / F. Kooman (gpj),
// © Martin Paljak, LGPL-3.0-or-later.
using NexaTech.GlobalPlatform.Data;
using NexaTech.GlobalPlatform.Tlv;

namespace NexaTech.GlobalPlatform;

/// <summary>The on-card registry, populated by parsing GET STATUS responses.</summary>
public sealed class GpRegistry
{
    private readonly List<GpRegistryEntry> _entries = [];

    public IReadOnlyList<GpRegistryEntry> Entries => _entries;

    public void Add(GpRegistryEntry entry)
    {
        // Fix up the kind in a single place: an application carrying SecurityDomain is an SSD.
        if (entry.HasPrivilege(Privilege.SecurityDomain) && entry.Kind == GpKind.App)
        {
            entry.Kind = GpKind.Ssd;
        }
        if (!_entries.Contains(entry))
        {
            _entries.Add(entry);
        }
    }

    public IEnumerable<GpRegistryEntry> AllPackages => _entries.Where(e => e.IsPackage);
    public IEnumerable<GpRegistryEntry> AllApplets => _entries.Where(e => e.IsApplet);
    public IEnumerable<GpRegistryEntry> AllDomains => _entries.Where(e => e.IsDomain);
    public IEnumerable<Aid> AllAids => _entries.Select(e => e.Aid);

    public GpRegistryEntry? GetIsd() => AllDomains.SingleOrDefault(e => e.Kind == GpKind.Isd);

    public GpRegistryEntry? ByModule(Aid applet) => _entries.FirstOrDefault(e => e.Modules.Contains(applet));

    public void ParseAndPopulate(int p1, ReadOnlySpan<byte> data, GpKind type, GpCardProfile profile)
    {
        if (profile.StatusUsesTags)
        {
            PopulateTags(data, type);
        }
        else
        {
            PopulateLegacy(p1, data, type, profile);
        }
    }

    // GET STATUS with tags (GPC 2.3 §11.1.7): a sequence of E3 templates.
    private void PopulateTags(ReadOnlySpan<byte> data, GpKind type)
    {
        var reader = new BerTlvReader(data);
        while (reader.TryReadNext(out var t))
        {
            if (t.Tag != GpTags.GpRegistryEntry || !t.IsConstructed)
            {
                continue;
            }
            var entry = new GpRegistryEntry { Kind = type };

            if (t.TryFindChild(GpTags.Aid, out var aid))
            {
                entry.Aid = new Aid(aid.Value);
            }
            if (t.TryFindChild(GpTags.LifecycleState, out var lc) && lc.Value.Length > 0)
            {
                entry.LifeCycle = lc.Value[0];
            }
            if (t.TryFindChild(GpTags.Privileges, out var privs))
            {
                entry.SetPrivileges(Privileges.Parse(privs.Value, 1, 3));
            }
            if (t.TryFindChild(GpTags.LoadFileDataBlock, out var lf))
            {
                entry.LoadFile = new Aid(lf.Value);
            }
            if (t.TryFindChild(0xCE, out var version))
            {
                entry.Version = version.Value.ToArray();
            }
            if (t.TryFindChild(0xCC, out var domain))
            {
                entry.Domain = new Aid(domain.Value);
            }

            // Multi-valued children: implicit-selection (CF) and modules (84).
            var children = t.EnumerateChildren();
            while (children.TryReadNext(out var child))
            {
                switch (child.Tag)
                {
                    case 0xCF:
                        if (child.Value.Length != 1)
                        {
                            throw new GpDataException("Tag CF not single byte", child.Value);
                        }
                        var v = child.Value[0] & 0xFF;
                        var c = v & 0x1F;
                        if ((v & 0x80) == 0x80) entry.ImplicitContactless.Add(c);
                        else if ((v & 0x40) == 0x40) entry.ImplicitContact.Add(c);
                        break;
                    case 0x84:
                        entry.AddModule(new Aid(child.Value));
                        break;
                }
            }

            Add(entry);
        }
    }

    // Legacy GET STATUS (no tags): len‖AID‖lifecycle‖privileges [‖ module list].
    private void PopulateLegacy(int p1, ReadOnlySpan<byte> data, GpKind type, GpCardProfile profile)
    {
        var offset = 0;
        try
        {
            while (offset < data.Length)
            {
                int len = data[offset++];
                var aid = new Aid(data.Slice(offset, len));
                offset += len;
                var lifecycle = data[offset++];
                var privileges = data[offset++];
                var entry = new GpRegistryEntry { Aid = aid, LifeCycle = lifecycle, Kind = type };

                if (type is GpKind.Isd or GpKind.App)
                {
                    entry.SetPrivileges(Privileges.Parse([privileges], 1, 3));
                }
                else if (type == GpKind.Pkg)
                {
                    if (privileges != 0x00)
                    {
                        throw new GpDataException($"Privileges of Load File is not 0x00 but {privileges:X2}");
                    }
                    if (profile.ReportsModules && p1 != 0x20)
                    {
                        int num = data[offset++];
                        for (var i = 0; i < num; i++)
                        {
                            len = data[offset++] & 0xFF;
                            entry.AddModule(new Aid(data.Slice(offset, len)));
                            offset += len;
                        }
                    }
                }
                Add(entry);
            }
        }
        catch (Exception e) when (e is ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            throw new GpDataException("Invalid response to GET STATUS");
        }
    }
}
