using System.Buffers.Binary;
using IoTTestServices.Core.Packets;

namespace IoTTestServices.Tests;

/// <summary>
/// Locks down the framing parser. Cases below cover short payloads being
/// half-parsed, all-NUL payloads producing nonsense OWD, and the sanity gate
/// rejecting send-times outside a plausible wall-clock window.
/// </summary>
public sealed class PayloadFramingTests
{
    private static byte[] BuildFrame(uint seq, long sentUnixNs, byte version = PayloadFraming.CurrentVersion)
    {
        var buf = new byte[PayloadFraming.PrefixSize + 4];
        buf[0] = (byte)'I'; buf[1] = (byte)'o'; buf[2] = (byte)'T'; buf[3] = (byte)'?';
        buf[4] = version;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(5, 4), seq);
        BinaryPrimitives.WriteInt64BigEndian(buf.AsSpan(9, 8), sentUnixNs);
        // 4 trailing app bytes; TryParse must ignore them, not consume them
        buf[17] = 0xDE; buf[18] = 0xAD; buf[19] = 0xBE; buf[20] = 0xEF;
        return buf;
    }

    private static long NowUnixNs() => (DateTime.UtcNow - DateTime.UnixEpoch).Ticks * 100L;

    [Fact]
    public void TryParse_returns_false_when_payload_is_shorter_than_prefix()
    {
        var truncated = "IoT?\x01\x00\x00\x00\x00"u8.ToArray(); // 9 bytes; half a frame
        Assert.False(PayloadFraming.TryParse(truncated, out var seq, out var sent));
        Assert.Equal(0, seq);
        Assert.Equal(0, sent);
    }

    [Fact]
    public void TryParse_returns_false_for_wrong_magic()
    {
        var frame = BuildFrame(7, NowUnixNs());
        frame[0] = (byte)'X'; // corrupt magic
        Assert.False(PayloadFraming.TryParse(frame, out _, out _));
    }

    [Fact]
    public void TryParse_returns_false_for_unknown_version()
    {
        var frame = BuildFrame(7, NowUnixNs(), version: 0x02);
        Assert.False(PayloadFraming.TryParse(frame, out _, out _));
    }

    [Fact]
    public void TryParse_rejects_zero_send_time_after_sanity_gate()
    {
        // pre-fix bug: all-NUL payload parsed as seq=0, sent=0 and produced
        // a multi-day OWD. sanity gate must reject.
        var frame = BuildFrame(seq: 0, sentUnixNs: 0);
        Assert.False(PayloadFraming.TryParse(frame, out _, out _));
    }

    [Fact]
    public void TryParse_rejects_pre_2020_send_time()
    {
        // 2010 sits before MinPlausibleSentUnixNs; reachable only by a
        // coincidental byte-pattern match.
        var year2010Ns = new DateTime(2010, 1, 1, 0, 0, 0, DateTimeKind.Utc) - DateTime.UnixEpoch;
        var frame = BuildFrame(seq: 1, sentUnixNs: year2010Ns.Ticks * 100L);
        Assert.False(PayloadFraming.TryParse(frame, out _, out _));
    }

    [Fact]
    public void TryParse_rejects_far_future_send_time()
    {
        // send-time > 1 day in the future is more plausibly a bit-flip than a clock 24h+ ahead
        var farFutureNs = NowUnixNs() + 7L * 24 * 60 * 60 * 1_000_000_000L;
        var frame = BuildFrame(seq: 1, sentUnixNs: farFutureNs);
        Assert.False(PayloadFraming.TryParse(frame, out _, out _));
    }

    [Fact]
    public void TryParse_accepts_realistic_send_time_and_extracts_fields()
    {
        var nowNs = NowUnixNs();
        var frame = BuildFrame(seq: 0xDEADBEEF, sentUnixNs: nowNs);
        Assert.True(PayloadFraming.TryParse(frame, out var seq, out var sent));
        Assert.Equal(0xDEADBEEFu, (uint)seq);
        Assert.Equal(nowNs, sent);
    }
}
