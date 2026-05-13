using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Storage;
using IoTTestServices.Echo.Udp;

namespace IoTTestServices.Runs;

/// <summary>
/// Server-initiated probe scheduler. <see cref="StartUdp"/> queues a background task
/// that emits N framed UDP datagrams to <c>host:port</c> at a fixed interval and
/// records each send in <c>probe_sends</c>. Replies come back through the normal
/// UDP echo path and correlate by <see cref="PacketRecord.ClientSeq"/>.
/// </summary>
public interface IProbeService
{
    /// <summary>Schedules a UDP probe batch and returns the batch id immediately.</summary>
    string StartUdp(long? runId, ProbeRequest request, CancellationToken serverShutdownCt);
}

internal sealed class ProbeService : IProbeService
{
    private const int MinPayloadLength = PayloadFraming.PrefixSize;
    private const int MaxPayloadLength = 1400; // leave room under typical NB-IoT MTU
    private const int MaxCount = 10_000;

    private readonly IPacketStore _store;
    private readonly ILogger<ProbeService> _logger;
    private readonly IUdpProbeSink _udpSink;

    public ProbeService(IPacketStore store, ILogger<ProbeService> logger, IUdpProbeSink udpSink)
    {
        _store = store;
        _logger = logger;
        _udpSink = udpSink;
    }

    public string StartUdp(long? runId, ProbeRequest request, CancellationToken serverShutdownCt)
    {
        var batchId = Guid.NewGuid().ToString("N");
        var target = ParseEndpoint(request.Target);
        var count = Math.Clamp(request.Count, 1, MaxCount);
        var interval = TimeSpan.FromMilliseconds(Math.Max(0, request.IntervalMs));
        var trailer = ParseTrailer(request.PayloadTrailerHex);

        var totalLen = PayloadFraming.PrefixSize + trailer.Length;
        if (totalLen > MaxPayloadLength)
            throw new ArgumentException($"Probe payload would exceed {MaxPayloadLength} bytes; reduce payloadTrailerHex.");

        // Fire-and-forget; honours server shutdown but is otherwise independent
        // of the request that started it.
        _ = Task.Run(() => RunBatchAsync(batchId, runId, target, count, interval, trailer, serverShutdownCt));
        _logger.LogInformation(
            "Probe batch {BatchId} scheduled: udp -> {Target}, count={Count}, intervalMs={Ms}, payloadLen={Len}",
            batchId, target, count, request.IntervalMs, totalLen);
        return batchId;
    }

    private async Task RunBatchAsync(
        string batchId,
        long? runId,
        IPEndPoint target,
        int count,
        TimeSpan interval,
        byte[] trailer,
        CancellationToken ct)
    {
        // Prefer the echo service's bound socket so probes leave from the same
        // source port the modem is talking to (NAT-friendly). Fall back to a
        // fresh client for cross-family targets or when echo is disabled / not
        // yet bound. The fallback works on direct-attach setups but loses NAT
        // compatibility; log it explicitly.
        var useSink = _udpSink.IsAvailable && _udpSink.AddressFamily == target.AddressFamily;
        UdpClient? fallbackClient = null;
        if (!useSink)
        {
            fallbackClient = new UdpClient(target.AddressFamily);
            _logger.LogWarning(
                "Probe batch {BatchId}: echo socket unavailable for target {Target} " +
                "(family={Family}); falling back to ephemeral source port. " +
                "Replies behind NAT may not return.",
                batchId, target, target.AddressFamily);
        }

        try
        {
            var buffer = new byte[PayloadFraming.PrefixSize + trailer.Length];
            Buffer.BlockCopy(trailer, 0, buffer, PayloadFraming.PrefixSize, trailer.Length);

            // magic + version constant; only seq + sent_unix_ns change per send
            buffer[0] = (byte)'I'; buffer[1] = (byte)'o'; buffer[2] = (byte)'T'; buffer[3] = (byte)'?';
            buffer[4] = PayloadFraming.CurrentVersion;

        for (uint seq = 0; seq < count && !ct.IsCancellationRequested; seq++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(5, 4), seq);
            var sentUnixNs = (DateTime.UtcNow - DateTime.UnixEpoch).Ticks * 100L;
            BinaryPrimitives.WriteInt64BigEndian(buffer.AsSpan(9, 8), sentUnixNs);

            var sentUtc = DateTime.UtcNow;
            var sentMonotonicNs = MonotonicTime.TicksToNs(Stopwatch.GetTimestamp());

            string status = "sent";
            string? error = null;
            try
            {
                if (useSink)
                {
                    await _udpSink.SendAsync(target, buffer, ct);
                }
                else
                {
                    await fallbackClient!.SendAsync(buffer, buffer.Length, target).WaitAsync(ct);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                status = "cancelled";
            }
            catch (Exception ex)
            {
                status = "failed";
                error = ex.Message;
                _logger.LogWarning(ex, "Probe batch {BatchId} send {Seq} to {Target} failed", batchId, seq, target);
            }

            try
            {
                await _store.AddProbeSendAsync(new ProbeSendRecord
                {
                    RunId = runId,
                    BatchId = batchId,
                    Protocol = TransportProtocol.Udp,
                    Target = target.ToString(),
                    SentUtc = sentUtc,
                    SentMonotonicNs = sentMonotonicNs,
                    Sequence = seq,
                    PayloadLength = buffer.Length,
                    Status = status,
                    Error = error
                }, CancellationToken.None);
            }
            catch (Exception logEx)
            {
                _logger.LogDebug(logEx, "Failed to persist probe send record {BatchId}/{Seq}", batchId, seq);
            }

            if (status == "cancelled") break;

            if (seq + 1 < count && interval > TimeSpan.Zero)
            {
                try { await Task.Delay(interval, ct); }
                catch (OperationCanceledException) { break; }
            }
        }

            _logger.LogInformation("Probe batch {BatchId} finished", batchId);
        }
        finally
        {
            fallbackClient?.Dispose();
        }
    }

    private static IPEndPoint ParseEndpoint(string target)
    {
        if (string.IsNullOrWhiteSpace(target))
            throw new ArgumentException("target must be 'ip:port'.");

        if (IPEndPoint.TryParse(target, out var parsed))
            return parsed;

        throw new ArgumentException($"Could not parse target '{target}' as ip:port.");
    }

    private static byte[] ParseTrailer(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex)) return Array.Empty<byte>();
        try { return Convert.FromHexString(hex.Replace(" ", "").Replace("-", "")); }
        catch (FormatException ex) { throw new ArgumentException($"payloadTrailerHex is not valid hex: {ex.Message}"); }
    }
}

/// <summary>JSON body for <c>POST /runs/{id}/probe</c>.</summary>
public sealed class ProbeRequest
{
    /// <summary>Currently only "udp".</summary>
    public string Protocol { get; set; } = "udp";

    /// <summary>"ip:port" the server should send to.</summary>
    public string Target { get; set; } = string.Empty;

    public int Count { get; set; } = 1;
    public int IntervalMs { get; set; } = 1000;

    /// <summary>
    /// Hex blob appended after the framing prefix (sequence + send time stay
    /// server-generated). Useful for testing specific MTU points.
    /// </summary>
    public string? PayloadTrailerHex { get; set; }
}
