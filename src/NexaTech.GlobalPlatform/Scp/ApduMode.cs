// Ported from pro.javacard.gp.GPSession.APDUMode — © Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform.Scp;

/// <summary>Secure channel message protection level; bit values match EXTERNAL AUTHENTICATE P1.</summary>
[Flags]
public enum ApduMode
{
    Clr = 0x00,
    Mac = 0x01,
    Enc = 0x02,
    Rmac = 0x10,
    Renc = 0x20,
}

public static class ApduModes
{
    /// <summary>GP AmdD (SCP03) §7.1.2.1 implications: RENC ⇒ ENC+RMAC, and ENC/RMAC ⇒ MAC.</summary>
    public static ApduMode Normalize(ApduMode mode)
    {
        if (mode.HasFlag(ApduMode.Renc))
        {
            mode |= ApduMode.Enc | ApduMode.Rmac;
        }
        if (mode.HasFlag(ApduMode.Enc) || mode.HasFlag(ApduMode.Rmac))
        {
            mode |= ApduMode.Mac;
        }
        return mode;
    }

    /// <summary>The P1 byte for EXTERNAL AUTHENTICATE.</summary>
    public static int ToP1(ApduMode mode) => (int)mode;
}
