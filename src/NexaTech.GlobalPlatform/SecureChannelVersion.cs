// Ported from pro.javacard.gp.GPSecureChannelVersion — © 2020 Martin Paljak, LGPL-3.0-or-later.
namespace NexaTech.GlobalPlatform;

/// <summary>Secure channel protocol identifier and implementation option (i).</summary>
public readonly struct SecureChannelVersion(ScpVersion scp, int i)
{
    /// <summary>Implementation option byte (i). 0 when unknown.</summary>
    public int I { get; } = i;

    public ScpVersion Scp { get; } = scp;

    public static SecureChannelVersion ValueOf(int scpValue, int i = 0)
    {
        if (!Enum.IsDefined((ScpVersion)scpValue))
        {
            throw new ArgumentException($"Unknown SCP version: {scpValue}", nameof(scpValue));
        }
        return new SecureChannelVersion((ScpVersion)scpValue, i);
    }

    public override string ToString() => I == 0 ? Scp.ToString() : $"{Scp} (i={I:x2})";
}

/// <summary>SCP identifier values as reported in the INITIALIZE UPDATE response.</summary>
public enum ScpVersion
{
    Scp01 = 1,
    Scp02 = 2,
    Scp03 = 3,
    Scp80 = 0x80,
}
