using System.Diagnostics;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// High-resolution per-packet timing helpers.
///   <c>recv_monotonic_ns</c>: <see cref="Stopwatch.GetTimestamp"/> rescaled to ns,
///   monotonic within one process.
///   <c>service_handle_ns</c>: handler duration in ns (replaces the misleading
///   <c>approx_rtt_ms</c> column).
/// </summary>
public static class MonotonicTime
{
    private static readonly double TicksToNanoseconds = 1_000_000_000d / Stopwatch.Frequency;

    public static long TicksToNs(long ticks) => (long)(ticks * TicksToNanoseconds);

    public static long ElapsedNs(long startTicks, long endTicks) =>
        (long)((endTicks - startTicks) * TicksToNanoseconds);
}
