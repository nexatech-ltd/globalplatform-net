using System.Runtime.CompilerServices;

namespace NexaTech.GlobalPlatform.Tlv;

/// <summary>
/// BER-TLV writer over a caller-owned <see cref="Span{Byte}"/> (typically stackalloc — GP command
/// payloads never exceed 255 bytes). <see cref="EndConstructed"/> back-patches the template
/// length, shifting the content right when it crosses into the 0x81/0x82 long form; that random
/// access is why this is span-based rather than an <c>IBufferWriter&lt;byte&gt;</c>.
/// </summary>
public ref struct BerTlvWriter(Span<byte> destination)
{
    private const int MaxDepth = 8;

    [InlineArray(MaxDepth)]
    private struct TemplateStack
    {
        private int _element0;
    }

    private readonly Span<byte> _buffer = destination;
    private TemplateStack _openTemplates;
    private int _depth;
    private int _position;

    public readonly int BytesWritten => _position;
    public readonly ReadOnlySpan<byte> WrittenSpan => _buffer[.._position];

    public void WriteTlv(uint tag, ReadOnlySpan<byte> value)
    {
        WriteTag(tag);
        WriteLength(value.Length);
        EnsureCapacity(value.Length);
        value.CopyTo(_buffer[_position..]);
        _position += value.Length;
    }

    public void WriteTlv(uint tag, byte value)
    {
        WriteTag(tag);
        WriteLength(1);
        EnsureCapacity(1);
        _buffer[_position++] = value;
    }

    /// <summary>Tag with a zero-length value (e.g. an empty C9 install-parameters field).</summary>
    public void WriteEmpty(uint tag)
    {
        WriteTag(tag);
        WriteLength(0);
    }

    /// <summary>Opens a constructed template; reserves one length byte to back-patch.</summary>
    public void BeginConstructed(uint tag)
    {
        if (_depth == MaxDepth)
        {
            throw new TlvException($"Templates nested deeper than {MaxDepth} levels.");
        }
        WriteTag(tag);
        EnsureCapacity(1);
        _openTemplates[_depth++] = _position;
        _buffer[_position++] = 0;
    }

    /// <summary>Closes the innermost template, patching its final length in place.</summary>
    public void EndConstructed()
    {
        if (_depth == 0)
        {
            throw new TlvException("EndConstructed without a matching BeginConstructed.");
        }
        var lengthPosition = _openTemplates[--_depth];
        var contentLength = _position - lengthPosition - 1;
        var lengthSize = MeasureLength(contentLength);
        if (lengthSize > 1)
        {
            var extra = lengthSize - 1;
            EnsureCapacity(extra);
            // Span.CopyTo is memmove-safe for this forward overlap.
            _buffer[(lengthPosition + 1).._position].CopyTo(_buffer[(lengthPosition + 1 + extra)..]);
            _position += extra;
        }
        WriteLengthAt(lengthPosition, contentLength, lengthSize);
    }

    /// <summary>Total encoded size of one TLV — for sizing buffers before writing.</summary>
    public static int MeasureTlv(uint tag, int valueLength) =>
        MeasureTag(tag) + MeasureLength(valueLength) + valueLength;

    public static int MeasureTag(uint tag) => tag switch
    {
        <= 0xFF => 1,
        <= 0xFFFF => 2,
        <= 0xFFFFFF => 3,
        _ => 4,
    };

    public static int MeasureLength(int valueLength) => valueLength switch
    {
        < 0 => throw new TlvException("Negative TLV length."),
        <= 0x7F => 1,
        <= 0xFF => 2,
        <= 0xFFFF => 3,
        _ => throw new TlvException($"Value of {valueLength} bytes exceeds the supported 0xFFFF."),
    };

    private void WriteTag(uint tag)
    {
        var size = MeasureTag(tag);
        EnsureCapacity(size);
        for (var i = size - 1; i >= 0; i--)
        {
            _buffer[_position++] = (byte)(tag >> (8 * i));
        }
    }

    private void WriteLength(int valueLength)
    {
        var size = MeasureLength(valueLength);
        EnsureCapacity(size);
        WriteLengthAt(_position, valueLength, size);
        _position += size;
    }

    private readonly void WriteLengthAt(int position, int valueLength, int size)
    {
        switch (size)
        {
            case 1:
                _buffer[position] = (byte)valueLength;
                break;
            case 2:
                _buffer[position] = 0x81;
                _buffer[position + 1] = (byte)valueLength;
                break;
            default:
                _buffer[position] = 0x82;
                _buffer[position + 1] = (byte)(valueLength >> 8);
                _buffer[position + 2] = (byte)valueLength;
                break;
        }
    }

    private readonly void EnsureCapacity(int needed)
    {
        if (_position + needed > _buffer.Length)
        {
            throw new TlvException(
                $"TLV output needs {_position + needed} bytes; the buffer holds {_buffer.Length}.");
        }
    }
}
