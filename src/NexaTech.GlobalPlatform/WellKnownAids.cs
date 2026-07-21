// Ported from pro.javacard.WellKnownAID (martinpaljak/capfile) — © 2018 Martin Paljak, MIT.
// The optional YAML/user-supplied AID lists are omitted (keeps the library dependency-free and AOT-safe);
// the built-in JavaCard and GlobalPlatform registries are retained verbatim.
namespace NexaTech.GlobalPlatform;

/// <summary>Names for well-known JavaCard package and GlobalPlatform AIDs.</summary>
public static class WellKnownAids
{
    private static readonly Dictionary<Aid, string> JavaCardRegistry = new()
    {
        [new Aid("A0000000620001")] = "java.lang",
        [new Aid("A0000000620002")] = "java.io",
        [new Aid("A0000000620003")] = "java.rmi",
        [new Aid("A0000000620101")] = "javacard.framework",
        [new Aid("A000000062010101")] = "javacard.framework.service",
        [new Aid("A0000000620102")] = "javacard.security",
        [new Aid("A0000000620201")] = "javacardx.crypto",
        [new Aid("A0000000620202")] = "javacardx.biometry",
        [new Aid("A0000000620203")] = "javacardx.external",
        [new Aid("A0000000620204")] = "javacardx.biometry1toN",
        [new Aid("A0000000620205")] = "javacardx.security",
        [new Aid("A000000062020801")] = "javacardx.framework.util",
        [new Aid("A00000006202080101")] = "javacardx.framework.util.intx",
        [new Aid("A000000062020802")] = "javacardx.framework.math",
        [new Aid("A000000062020803")] = "javacardx.framework.tlv",
        [new Aid("A000000062020804")] = "javacardx.framework.string",
        [new Aid("A0000000620209")] = "javacardx.apdu",
        [new Aid("A000000062020901")] = "javacardx.apdu.util",
    };

    private static readonly Dictionary<Aid, string> WellKnownRegistry = new()
    {
        [new Aid("A00000015100")] = "org.globalplatform",
        [new Aid("A0000000030000")] = "visa.openplatform",
        [new Aid("A0000000090003FFFFFFFF8910710001")] = "sim.access",
        [new Aid("A0000000090003FFFFFFFF8910710002")] = "sim.toolkit",
        [new Aid("A0000001515350")] = "SSD creation package",
        [new Aid("A000000151535041")] = "SSD creation applet",
    };

    public static string? GetJavaCardName(Aid aid) => JavaCardRegistry.GetValueOrDefault(aid);

    public static string? GetName(Aid aid) =>
        WellKnownRegistry.GetValueOrDefault(aid) ?? JavaCardRegistry.GetValueOrDefault(aid);
}
