using NexaTech.GlobalPlatform;

namespace NexaTech.GlobalPlatform.Tests;

public class ResponseApduTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Fact]
    public void Parse_SuccessWithData_SplitsDataAndStatus()
    {
        var response = ResponseApdu.Parse(Hex("6F108408A000000151000000A5049F6501FF9000"));

        Assert.True(response.IsSuccess);
        Assert.Equal(StatusWord.Success, response.Status);
        Assert.Equal(Hex("6F108408A000000151000000A5049F6501FF"), response.Data.ToArray());
    }

    [Fact]
    public void Parse_StatusOnly_YieldsEmptyData()
    {
        var response = ResponseApdu.Parse(Hex("6A82"));

        Assert.False(response.IsSuccess);
        Assert.Equal(StatusWord.AppletOrFileNotFound, response.Status);
        Assert.Equal(0, response.Data.Length);
    }

    [Fact]
    public void Parse_61Family_MasksStatusButKeepsRawLowByte()
    {
        var response = ResponseApdu.Parse(Hex("6110"));

        Assert.Equal(StatusWord.ResponseBytesAvailable, response.Status);
        Assert.Equal(0x6110, response.RawStatus);
        Assert.Equal(0x10, response.RawStatus.AvailableBytes());
    }

    [Fact]
    public void Parse_ShorterThanTwoBytes_Throws()
    {
        static void Act() => ResponseApdu.Parse(new byte[] { 0x90 });

        var ex = Record.Exception(Act);
        Assert.IsType<GpException>(ex);
    }

    [Fact]
    public void ThrowIfError_OnFailureStatus_ThrowsWithOperationAndStatus()
    {
        static void Act() => ResponseApdu.Parse(new byte[] { 0x6A, 0x88 }).ThrowIfError("DELETE");

        var ex = Assert.IsType<GpStatusException>(Record.Exception(Act));
        Assert.Equal("DELETE", ex.Operation);
        Assert.Equal(StatusWord.ReferencedDataNotFound, ex.Status);
        Assert.Contains("0x6A88", ex.Message);
    }

    [Fact]
    public void ThrowIfError_OnSuccess_DoesNotThrow()
    {
        static void Act() => ResponseApdu.Parse(new byte[] { 0x90, 0x00 }).ThrowIfError("SELECT");

        Assert.Null(Record.Exception(Act));
    }
}
