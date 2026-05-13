using IoTTestServices.Core.Runs;

namespace IoTTestServices.Tests;

/// <summary>
/// HTTP / HTTPS mirror services use this to extract the explicit run binding
/// from the request. Tests here lock in case-insensitivity, whitespace
/// tolerance, malformed-value safety and absence handling.
/// </summary>
public sealed class RunHeadersTests
{
    [Fact]
    public void Returns_value_for_canonical_header()
    {
        var headers = new[] { "X-IoT-Run-Id: 7", "User-Agent: modem-fw/1.0" };
        Assert.Equal(7L, RunHeaders.TryReadRunId(headers));
    }

    [Fact]
    public void Header_name_match_is_case_insensitive()
    {
        var headers = new[] { "x-iot-run-id: 12" };
        Assert.Equal(12L, RunHeaders.TryReadRunId(headers));
    }

    [Fact]
    public void Whitespace_around_value_is_tolerated()
    {
        var headers = new[] { "X-IoT-Run-Id:    99   " };
        Assert.Equal(99L, RunHeaders.TryReadRunId(headers));
    }

    [Fact]
    public void Returns_null_when_value_is_not_a_valid_long()
    {
        var headers = new[] { "X-IoT-Run-Id: not-a-number" };
        Assert.Null(RunHeaders.TryReadRunId(headers));
    }

    [Fact]
    public void Returns_null_when_header_is_absent()
    {
        var headers = new[] { "Host: example", "Accept: */*" };
        Assert.Null(RunHeaders.TryReadRunId(headers));
    }

    [Fact]
    public void Skips_lines_without_a_colon()
    {
        // missing colon must not crash the parser
        var headers = new[] { "garbage_no_colon", "X-IoT-Run-Id: 5" };
        Assert.Equal(5L, RunHeaders.TryReadRunId(headers));
    }
}
