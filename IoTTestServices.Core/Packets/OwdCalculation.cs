namespace IoTTestServices.Core.Packets;

/// <summary>
/// Computes a one-way-delay sample from a packet's framed send timestamp and the
/// server-observed receive timestamp. Used by the dashboard, exports, and
/// <see cref="Runs.RunSummaryCalculator"/> so all three agree on what "framed" and
/// "sane" mean.
///
/// Filters:
///   * <c>client_sent_unix_ns &lt;= 0</c>: corrupt framing or an all-NUL payload
///     that pre-tightening matched as a frame.
///   * Deltas outside ±<see cref="SanityCutoffMs"/>: coincidentally-matched bytes,
///     not real network behaviour.
///
/// Negative deltas inside the cutoff are kept: clock skew is real signal worth seeing.
/// </summary>
public static class OwdCalculation
{
    /// <summary>
    /// Cutoff at which deltas count as garbage rather than skew. 24 h is generous;
    /// real cellular OWD stays under 30 s even on pathological retries.
    /// </summary>
    public const double SanityCutoffMs = 24d * 60d * 60d * 1000d;

    private const long OneDayNs = 24L * 60L * 60L * 1_000_000_000L;

    /// <summary>
    /// True (with <paramref name="owdMs"/> set) when the packet has a usable framed
    /// send timestamp. False (with owdMs = 0) when unframed, corrupt, or implausible.
    /// </summary>
    public static bool TryCompute(PacketRecord p, out double owdMs)
    {
        owdMs = 0;
        if (p.ClientSentUnixNs is not { } sentNs) return false;
        if (sentNs <= 0) return false;

        var recvNs = (p.TimestampUtc - DateTime.UnixEpoch).Ticks * 100L; // 100 ns per .NET tick

        // Sent must be roughly contemporaneous with recv; > 1 day ahead => corrupt.
        if (sentNs > recvNs + OneDayNs) return false;

        owdMs = (recvNs - sentNs) / 1_000_000d;
        return Math.Abs(owdMs) <= SanityCutoffMs;
    }
}
