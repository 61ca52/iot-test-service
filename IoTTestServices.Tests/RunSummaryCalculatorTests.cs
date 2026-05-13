using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;

namespace IoTTestServices.Tests;

/// <summary>
/// Locks down the summary calculator's grouping and percentile maths. R-7 linear
/// interpolation drives the headline owd_ms_p50 / p95 columns in
/// <c>modem_protocol_summary</c>; drift here silently shifts every cross-modem
/// comparison.
/// </summary>
public sealed class RunSummaryCalculatorTests
{
    private static PacketRecord MakePacket(
        TransportProtocol proto,
        long? testId = null,
        int payloadLen = 64,
        long? sendOffsetMs = null,
        long? serviceHandleNs = null)
    {
        var nowTicks = DateTime.UtcNow.Ticks;
        var record = new PacketRecord
        {
            TimestampUtc = new DateTime(nowTicks, DateTimeKind.Utc),
            Protocol = proto,
            ServiceName = proto.ToString().ToLowerInvariant(),
            LocalEndpoint = "0.0.0.0:5001",
            RemoteEndpoint = "10.8.0.42:5001",
            PayloadLength = payloadLen,
            Payload = new byte[payloadLen],
            TestId = testId,
            ServiceHandleNs = serviceHandleNs,
        };
        if (sendOffsetMs is { } off)
        {
            record.ClientSentUnixNs = (record.TimestampUtc - DateTime.UnixEpoch).Ticks * 100L - off * 1_000_000L;
        }
        return record;
    }

    [Fact]
    public void Empty_inputs_produce_no_rows()
    {
        var result = RunSummaryCalculator.Compute(
            Array.Empty<PacketRecord>(),
            Array.Empty<FailureRecord>(),
            Array.Empty<HandshakeRecord>());
        Assert.Empty(result);
    }

    [Fact]
    public void Groups_rows_by_protocol_and_counts_distinct_sessions()
    {
        var packets = new[]
        {
            MakePacket(TransportProtocol.Udp,  testId: 1),
            MakePacket(TransportProtocol.Udp,  testId: 1),
            MakePacket(TransportProtocol.Udp,  testId: 2),
            MakePacket(TransportProtocol.Tcp,  testId: 3),
        };

        var result = RunSummaryCalculator.Compute(packets, Array.Empty<FailureRecord>(), Array.Empty<HandshakeRecord>());

        Assert.Equal(2, result.Count);
        var udp = result.Single(r => r.Protocol == TransportProtocol.Udp);
        Assert.Equal(3, udp.Packets);
        Assert.Equal(2, udp.Sessions);

        var tcp = result.Single(r => r.Protocol == TransportProtocol.Tcp);
        Assert.Equal(1, tcp.Packets);
        Assert.Equal(1, tcp.Sessions);
    }

    [Fact]
    public void Bytes_total_sums_payload_lengths()
    {
        var packets = new[]
        {
            MakePacket(TransportProtocol.Udp, payloadLen: 100),
            MakePacket(TransportProtocol.Udp, payloadLen: 250),
            MakePacket(TransportProtocol.Udp, payloadLen: 50),
        };
        var result = RunSummaryCalculator.Compute(packets, Array.Empty<FailureRecord>(), Array.Empty<HandshakeRecord>());
        Assert.Equal(400L, result.Single().BytesTotal);
    }

    [Fact]
    public void Owd_p50_and_p95_use_R7_linear_interpolation()
    {
        // 11 framed packets with OWDs of 0, 1, 2, ... 10 ms. R-7 percentile:
        //   p50 = sample[(0.50)*(11-1)] = sample[5.0]            = 5
        //   p95 = sample[(0.95)*(11-1)] = sample[9.5] = 9 + 0.5*(10-9) = 9.5
        var packets = Enumerable.Range(0, 11)
            .Select(i => MakePacket(TransportProtocol.Udp, sendOffsetMs: i))
            .ToArray();

        var result = RunSummaryCalculator.Compute(packets, Array.Empty<FailureRecord>(), Array.Empty<HandshakeRecord>())
                                         .Single();

        Assert.Equal(11, result.OwdSamples);
        Assert.Equal(5d, result.OwdMsP50!.Value, precision: 1);
        Assert.Equal(9.5d, result.OwdMsP95!.Value, precision: 1);
    }

    [Fact]
    public void Owd_skips_unframed_and_zero_send_time_packets()
    {
        var packets = new[]
        {
            MakePacket(TransportProtocol.Udp),                    // unframed
            MakePacket(TransportProtocol.Udp, sendOffsetMs: 5),   // 5 ms OWD
            MakePacket(TransportProtocol.Udp, sendOffsetMs: 7),   // 7 ms
        };

        // force one packet to look like the corrupt all-NUL framing case
        packets[0].ClientSentUnixNs = 0;

        var result = RunSummaryCalculator.Compute(packets, Array.Empty<FailureRecord>(), Array.Empty<HandshakeRecord>())
                                         .Single();
        Assert.Equal(2, result.OwdSamples); // only the two real samples
        Assert.Equal(6d, result.OwdMsAvg!.Value, precision: 1);
    }

    [Fact]
    public void Handshake_outcome_buckets_split_correctly()
    {
        var hs = new[]
        {
            new HandshakeRecord { Protocol = TransportProtocol.Tls, ServiceName = "tls", Outcome = "success", DurationMs = 100, StartedUtc = DateTime.UtcNow, RemoteEndpoint = "x:1" },
            new HandshakeRecord { Protocol = TransportProtocol.Tls, ServiceName = "tls", Outcome = "success", DurationMs = 200, StartedUtc = DateTime.UtcNow, RemoteEndpoint = "x:1" },
            new HandshakeRecord { Protocol = TransportProtocol.Tls, ServiceName = "tls", Outcome = "failed",                StartedUtc = DateTime.UtcNow, RemoteEndpoint = "x:1" },
            new HandshakeRecord { Protocol = TransportProtocol.Tls, ServiceName = "tls", Outcome = "timeout",               StartedUtc = DateTime.UtcNow, RemoteEndpoint = "x:1" },
        };
        var result = RunSummaryCalculator.Compute(Array.Empty<PacketRecord>(), Array.Empty<FailureRecord>(), hs)
                                         .Single();
        Assert.Equal(2, result.HandshakesSuccess);
        Assert.Equal(1, result.HandshakesFailed);
        Assert.Equal(1, result.HandshakesTimeout);
        Assert.Equal(150d, result.HandshakeAvgMs!.Value, precision: 1);
    }
}
