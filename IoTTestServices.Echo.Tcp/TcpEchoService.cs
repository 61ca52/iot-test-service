using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Core.Services;
using IoTTestServices.Core.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IoTTestServices.Echo.Tcp;

/// <summary>
/// TCP echo service. Reflects every received chunk of stream data and records the exchange.
/// </summary>
public sealed class TcpEchoService : BackgroundService
{
    private const int ReadBufferSize = 8192;

    private readonly ILogger<TcpEchoService> _logger;
    private readonly TcpEchoOptions _options;
    private readonly IPacketStore _packetStore;
    private readonly IRunResolver _runResolver;
    private readonly IPAddress _bindAddress;

    public TcpEchoService(
        ILogger<TcpEchoService> logger,
        IOptions<TcpEchoOptions> options,
        IPacketStore packetStore,
        IRunResolver runResolver)
    {
        _logger = logger;
        _options = options.Value;
        _packetStore = packetStore;
        _runResolver = runResolver;
        _bindAddress = IPAddress.Parse(_options.BindAddress);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation("TCP Echo Service disabled via configuration.");
            return;
        }

        var listener = new TcpListener(_bindAddress, _options.Port);
        listener.Start();
        _logger.LogInformation("TCP Echo Service listening on {Address}:{Port}", _bindAddress, _options.Port);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(stoppingToken);
                _ = HandleClientAsync(client, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "TCP accept error");
                await TryLogFailureAsync("TCP accept", null, ex, stoppingToken);
            }
        }

        listener.Stop();
        _logger.LogInformation("TCP Echo Service stopped");
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            var endpoint = client.Client.RemoteEndPoint;
            _logger.LogDebug("TCP client connected from {Endpoint}", endpoint);

            try
            {
                await using var stream = client.GetStream();
                var buffer = new byte[ReadBufferSize];
                var totalBytes = 0L;
                var packetCount = 0L;

                while (!ct.IsCancellationRequested)
                {
                    var readStarted = Stopwatch.GetTimestamp();
                    var bytesRead = await stream.ReadAsync(buffer, ct);
                    var readCompleted = Stopwatch.GetTimestamp();

                    if (bytesRead == 0)
                        break; // client disconnected

                    _logger.LogDebug("TCP recv {Bytes}B from {Endpoint}", bytesRead, endpoint);

                    totalBytes += bytesRead;
                    packetCount += 1;

                    await TryLogPacketAsync(
                        buffer.AsSpan(0, bytesRead).ToArray(), endpoint, readStarted, readCompleted, ct);

                    await stream.WriteAsync(buffer.AsMemory(0, bytesRead), ct);
                }

                _logger.LogInformation(
                    "TCP client session summary for {Endpoint}: {Packets} packets, {Bytes} bytes total",
                    endpoint, packetCount, totalBytes);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "TCP client error for {Endpoint}", endpoint);
                await TryLogFailureAsync("TCP read/write", endpoint, ex, ct);
            }

            _logger.LogDebug("TCP client disconnected from {Endpoint}", endpoint);
        }
    }

    private async Task TryLogPacketAsync(
        byte[] payload,
        EndPoint? remoteEndpoint,
        long readStartedTicks,
        long readCompletedTicks,
        CancellationToken ct)
    {
        try
        {
            var elapsedMs = Stopwatch.GetElapsedTime(readStartedTicks, readCompletedTicks).TotalMilliseconds;
            var serviceHandleNs = MonotonicTime.ElapsedNs(readStartedTicks, readCompletedTicks);
            var recvMonotonicNs = MonotonicTime.TicksToNs(readStartedTicks);
            var remoteString = remoteEndpoint?.ToString() ?? string.Empty;
            var runId = remoteString.Length == 0
                ? null
                : await _runResolver.ResolveAsync(remoteString, ct);

            long? clientSeq = null;
            long? clientSentUnixNs = null;
            if (PayloadFraming.TryParse(payload, out var seq, out var sentNs))
            {
                clientSeq = seq;
                clientSentUnixNs = sentNs;
            }

            var record = new PacketRecord
            {
                TimestampUtc = DateTime.UtcNow,
                ServiceName = EchoServiceNames.Tcp,
                Protocol = TransportProtocol.Tcp,
                LocalEndpoint = $"{_bindAddress}:{_options.Port}",
                RemoteEndpoint = remoteString,
                PayloadLength = payload.Length,
                Payload = payload,
                ApproximateRttMs = elapsedMs,
                ServiceHandleNs = serviceHandleNs,
                RecvMonotonicNs = recvMonotonicNs,
                ClientSeq = clientSeq,
                ClientSentUnixNs = clientSentUnixNs,
                RunId = runId
            };

            await _packetStore.AddAsync(record, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to persist TCP packet");
        }
    }

    private async Task TryLogFailureAsync(string stage, EndPoint? remoteEndpoint, Exception exception, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
            return;

        try
        {
            var runId = remoteEndpoint is null
                ? null
                : await _runResolver.ResolveAsync(remoteEndpoint.ToString()!, ct);
            var failure = FailureRecordFactory.FromException(
                EchoServiceNames.Tcp, TransportProtocol.Tcp, remoteEndpoint, stage, exception, runId);
            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch (Exception logEx)
        {
            _logger.LogDebug(logEx, "Failed to persist TCP failure record for {Remote}", remoteEndpoint);
        }
    }
}
