using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Storage;

namespace IoTTestServices.Core.Runs;

/// <summary>
/// Builds the frozen <see cref="RunSummaryRecord"/> rows for a run by grouping
/// stored packets / failures / handshakes by transport protocol. One row per
/// (run_id, protocol), even when the protocol only has failures or handshakes,
/// so the absence of packets is visible in a summary join instead of NULL.
/// </summary>
public static class RunSummaryCalculator
{
    public static async Task<IReadOnlyList<RunSummaryRecord>> ComputeAsync(
        IPacketStore store,
        long runId,
        CancellationToken ct)
    {
        var packets = await store.QueryAsync(new PacketQuery { RunId = runId, MaxRows = 1_000_000 }, ct);
        var failures = await store.QueryFailuresAsync(new FailureQuery { RunId = runId, MaxRows = 1_000_000 }, ct);
        var handshakes = await store.QueryHandshakesAsync(new HandshakeQuery { RunId = runId, MaxRows = 1_000_000 }, ct);
        return Compute(packets, failures, handshakes);
    }

    public static IReadOnlyList<RunSummaryRecord> Compute(
        IReadOnlyList<PacketRecord> packets,
        IReadOnlyList<FailureRecord> failures,
        IReadOnlyList<HandshakeRecord> handshakes)
    {
        var protocols = new HashSet<TransportProtocol>();
        foreach (var p in packets) protocols.Add(p.Protocol);
        foreach (var f in failures) protocols.Add(f.Protocol);
        foreach (var h in handshakes) protocols.Add(h.Protocol);

        var rows = new List<RunSummaryRecord>(protocols.Count);
        var nowUtc = DateTime.UtcNow;

        foreach (var proto in protocols.OrderBy(p => (int)p))
        {
            var ps = packets.Where(p => p.Protocol == proto).ToArray();
            var fs = failures.Where(f => f.Protocol == proto).ToArray();
            var hs = handshakes.Where(h => h.Protocol == proto).ToArray();

            var owdSamples = ComputeOwdMs(ps);

            rows.Add(new RunSummaryRecord
            {
                Protocol = proto,
                ComputedUtc = nowUtc,
                FirstPacketUtc = ps.Length > 0 ? ps.Min(p => p.TimestampUtc) : null,
                LastPacketUtc = ps.Length > 0 ? ps.Max(p => p.TimestampUtc) : null,
                Packets = ps.Length,
                Sessions = ps.Where(p => p.TestId.HasValue).Select(p => p.TestId!.Value).Distinct().Count(),
                FramedPackets = ps.Count(p => p.ClientSeq.HasValue),
                Failures = fs.Length,
                HandshakesSuccess = hs.Count(h => h.Outcome == "success"),
                HandshakesFailed = hs.Count(h => h.Outcome == "failed"),
                HandshakesTimeout = hs.Count(h => h.Outcome == "timeout"),
                HandshakeAvgMs = hs.Where(h => h.Outcome == "success" && h.DurationMs.HasValue)
                                   .Select(h => h.DurationMs!.Value)
                                   .DefaultIfEmpty(double.NaN)
                                   .Average() is var avg && double.IsNaN(avg) ? null : avg,
                ServiceHandleAvgNs = ps.Where(p => p.ServiceHandleNs.HasValue)
                                       .Select(p => (double)p.ServiceHandleNs!.Value)
                                       .DefaultIfEmpty(double.NaN)
                                       .Average() is var avgNs && double.IsNaN(avgNs) ? null : avgNs,
                OwdSamples = owdSamples.Length,
                OwdMsAvg = owdSamples.Length == 0 ? null : owdSamples.Average(),
                OwdMsP50 = Percentile(owdSamples, 0.50),
                OwdMsP95 = Percentile(owdSamples, 0.95),
                BytesTotal = ps.Sum(p => (long)p.PayloadLength)
            });
        }

        return rows;
    }

    // OWD samples in ms for packets with a usable framing prefix. Rule set lives
    // in OwdCalculation so summary, dashboard, and exports all count the same.
    private static double[] ComputeOwdMs(IReadOnlyList<PacketRecord> packets)
    {
        var result = new List<double>(packets.Count);
        foreach (var p in packets)
        {
            if (OwdCalculation.TryCompute(p, out var owdMs))
                result.Add(owdMs);
        }
        return result.ToArray();
    }

    // Linear-interpolation percentile (R-7). Null when the sample is empty.
    private static double? Percentile(double[] samples, double q)
    {
        if (samples.Length == 0) return null;
        if (samples.Length == 1) return samples[0];

        var sorted = (double[])samples.Clone();
        Array.Sort(sorted);

        var rank = q * (sorted.Length - 1);
        var lo = (int)Math.Floor(rank);
        var hi = (int)Math.Ceiling(rank);
        if (lo == hi) return sorted[lo];
        var frac = rank - lo;
        return sorted[lo] + frac * (sorted[hi] - sorted[lo]);
    }
}
