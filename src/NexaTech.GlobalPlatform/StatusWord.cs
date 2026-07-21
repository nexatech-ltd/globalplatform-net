namespace NexaTech.GlobalPlatform;

/// <summary>
/// ISO 7816-4 / GlobalPlatform status words. The masked families (61xx, 6Cxx) map to a single
/// member each; the exact low byte stays available via <see cref="ResponseApdu.RawStatus"/> and
/// <see cref="StatusWordExtensions.AvailableBytes"/>.
/// </summary>
public enum StatusWord : ushort
{
    Success = 0x9000,

    /// <summary>61xx — more response bytes available via GET RESPONSE.</summary>
    ResponseBytesAvailable = 0x6100,

    /// <summary>6283 — selected file / card life cycle state is invalid (e.g. CARD_LOCKED).</summary>
    CardLocked = 0x6283,

    /// <summary>6300 — no specific diagnosis; in GP secure channels: host cryptogram verification failed.</summary>
    AuthenticationFailed = 0x6300,

    WrongLength = 0x6700,
    LogicalChannelNotSupported = 0x6881,
    SecureMessagingNotSupported = 0x6882,
    SecurityStatusNotSatisfied = 0x6982,
    ConditionsOfUseNotSatisfied = 0x6985,
    AppletSelectFailed = 0x6999,
    IncorrectDataInCommand = 0x6A80,
    FunctionNotSupported = 0x6A81,
    AppletOrFileNotFound = 0x6A82,
    NotEnoughMemory = 0x6A84,
    IncorrectP1P2 = 0x6A86,
    ReferencedDataNotFound = 0x6A88,

    /// <summary>6Cxx — wrong Le; the low byte carries the exact available length.</summary>
    WrongLe = 0x6C00,

    InstructionNotSupported = 0x6D00,
    ClassNotSupported = 0x6E00,
}

public static class StatusWordExtensions
{
    /// <summary>Maps a raw SW1 SW2 to the enum, collapsing the 61xx/6Cxx families.</summary>
    public static StatusWord ToStatusWord(this ushort raw) => (raw & 0xFF00) switch
    {
        0x6100 => StatusWord.ResponseBytesAvailable,
        0x6C00 => StatusWord.WrongLe,
        _ => (StatusWord)raw,
    };

    public static bool IsSuccess(this StatusWord sw) => sw == StatusWord.Success;

    /// <summary>True for the ISO warning families 62xx / 63xx (processing completed with warning).</summary>
    public static bool IsWarning(this StatusWord sw) => ((ushort)sw & 0xFE00) == 0x6200;

    /// <summary>True for 61xx — the card holds response bytes for GET RESPONSE.</summary>
    public static bool HasMoreData(this StatusWord sw) => ((ushort)sw & 0xFF00) == 0x6100;

    /// <summary>Low byte of a raw 61xx/6Cxx status word — the exact byte count the card reports.</summary>
    public static int AvailableBytes(this ushort rawStatus) => rawStatus & 0xFF;

    /// <summary>Human-readable description. A switch expression, so AOT-safe (no Enum.GetName reflection).</summary>
    public static string Describe(this StatusWord sw) => sw switch
    {
        StatusWord.Success => "success",
        StatusWord.ResponseBytesAvailable => "response bytes available",
        StatusWord.CardLocked => "card or file locked",
        StatusWord.AuthenticationFailed => "authentication failed / no specific diagnosis",
        StatusWord.WrongLength => "wrong length",
        StatusWord.LogicalChannelNotSupported => "logical channel not supported",
        StatusWord.SecureMessagingNotSupported => "secure messaging not supported",
        StatusWord.SecurityStatusNotSatisfied => "security status not satisfied",
        StatusWord.ConditionsOfUseNotSatisfied => "conditions of use not satisfied",
        StatusWord.AppletSelectFailed => "applet selection failed",
        StatusWord.IncorrectDataInCommand => "incorrect data in command",
        StatusWord.FunctionNotSupported => "function not supported",
        StatusWord.AppletOrFileNotFound => "application or file not found",
        StatusWord.NotEnoughMemory => "not enough memory space",
        StatusWord.IncorrectP1P2 => "incorrect P1 P2",
        StatusWord.ReferencedDataNotFound => "referenced data not found",
        StatusWord.WrongLe => "wrong Le",
        StatusWord.InstructionNotSupported => "instruction not supported",
        StatusWord.ClassNotSupported => "class not supported",
        _ => $"unknown status 0x{(ushort)sw:X4}",
    };
}
