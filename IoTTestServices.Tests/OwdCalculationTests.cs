using IoTTestServices.Core.Packets;

namespace IoTTestServices.Tests;

/// <summary>
/// Pins the shared "is this packet's framed timestamp usable?" rule used by the
/// dashboard, CSV export, JSON export and run-summary calculator.
/// </summary>
public sealed class OwdCalculationTests
{
    private static long NowUnixNs() => (DateTime.UtcNow - DateTime.UnixEpoch).Ticks * 100L;

    [Fact]
    public void Returns_false_when_packet_has_no_framed_send_time()
    {
        var p = new PacketRecord { TimestampUtc = DateTime.UtcNow, ClientSentUnixNs = null };
        Assert.False(OwdCalculation.TryCompute(p, out var owd));
        Assert.Equal(0d, owd);
    }

    [Fact]
    public void Returns_false_when_send_time_is_zero()
    {
        // pre-fix this returned ~1.7e12 ms (unix ms since 1970)
        var p = new PacketRecord { TimestampUtc = DateTime.UtcNow, ClientSentUnixNs = 0 };
        Assert.False(OwdCalculation.TryCompute(p, out var owd));
        Assert.Equal(0d, owd);
    }

    [Fact]
    public void Returns_false_when_send_time_is_far_in_the_future()
    {
        // Server received "now" but client's clock supposedly says next century.
        var p = new PacketRecord
        {
            TimestampUtc = DateTime.UtcNow,
            ClientSentUnixNs = NowUnixNs() + 7L * 24 * 60 * 60 * 1_000_000_000L,
        };
        Assert.False(OwdCalculation.TryCompute(p, out _));
    }

    [Fact]
    public void Computes_a_realistic_positive_owd_in_milliseconds()
    {
        var sent = NowUnixNs();
        var p = new PacketRecord
        {
            TimestampUtc = DateTime.UnixEpoch.AddTicks((sent + 25_000_000L) / 100L), // recv 25 ms after send
            ClientSentUnixNs = sent,
        };

        Assert.True(OwdCalculation.TryCompute(p, out var owd));
        Assert.InRange(owd, 24d, 26d);
    }

    [Fact]
    public void Keeps_negative_skew_inside_cutoff()
    {
        // Client clock 1 s ahead of server: real research signal, not a bug.
        // Must round-trip as a negative ms value.
        var sent = NowUnixNs();
        var p = new PacketRecord
        {
            TimestampUtc = DateTime.UnixEpoch.AddTicks((sent - 1_000_000_000L) / 100L),
            ClientSentUnixNs = sent,
        };

        Assert.True(OwdCalculation.TryCompute(p, out var owd));
        Assert.InRange(owd, -1001d, -999d);
    }

    [Fact]
    public void Rejects_absurd_skew_beyond_cutoff()
    {
        var sent = NowUnixNs();
        var p = new PacketRecord
        {
            // Receive 30 days before the parsed send: not real skew, must drop.
            TimestampUtc = DateTime.UnixEpoch.AddTicks((sent - 30L * 24 * 60 * 60 * 1_000_000_000L) / 100L),
            ClientSentUnixNs = sent,
        };

        Assert.False(OwdCalculation.TryCompute(p, out _));
    }
}
