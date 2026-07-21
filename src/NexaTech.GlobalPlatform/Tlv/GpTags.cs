namespace NexaTech.GlobalPlatform.Tlv;

/// <summary>
/// Well-known GlobalPlatform / ISO 7816 tags, packed big-endian into a <see cref="uint"/> exactly
/// as the specifications quote them (0x6F, 0x9F7F, 0x5F2D…).
/// </summary>
public static class GpTags
{
    public const uint FciTemplate = 0x6F;
    public const uint FileControlParameters = 0x62;
    public const uint ProprietaryData = 0xA5;
    public const uint ApplicationAid = 0x84;
    public const uint Aid = 0x4F;
    public const uint Cplc = 0x9F7F;
    public const uint LanguagePreference = 0x5F2D;
    public const uint GpRegistryEntry = 0xE3;
    public const uint LoadFileDataBlock = 0xC4;
    public const uint DapBlock = 0xE2;
    public const uint DapSignature = 0xC3;
    public const uint InstallParameters = 0xC9;
    public const uint LifecycleState = 0x9F70;
    public const uint Privileges = 0xC5;
}
