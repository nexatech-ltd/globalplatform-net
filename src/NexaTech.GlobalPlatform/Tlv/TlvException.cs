namespace NexaTech.GlobalPlatform.Tlv;

/// <summary>A BER-TLV structure is malformed or does not fit the destination buffer.</summary>
public sealed class TlvException(string message) : GpException(message);
