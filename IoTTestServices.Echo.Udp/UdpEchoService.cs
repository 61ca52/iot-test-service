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

namespace IoTTestServices.Echo.Udp;

/// <summary>
/// UDP echo service. Reflects every received datagram and records the exchange.
/// Also exposes <see cref="IUdpProbeSink"/> so server-initiated probes can leave
/// from the same source port the modem already speaks to (NAT-friendly).
/// </summary>
public sealed class UdpEchoService : BackgroundService, IUdpProbeSink
{
    private readonly ILogger<UdpEchoService> _logger;
    private readonly UdpEchoOptions _options;
    private readonly IPacketStore _packetStore;
    private readonly IRunResolver _runResolver;
    private readonly IPAddress _bindAddress;

    private UdpClient? _udpClient;
    private volatile bool _ready;

    public UdpEchoService(
        ILogger<UdpEchoService> logger,
        IOptions<UdpEchoOptions> options,
        IPacketStore packetStore,
        IRunResolver runResolver)
    {
        _logger = logger;
        _options = options.Value;
        _packetStore = packetStore;
        _runResolver = runResolver;
        _bindAddress = IPAddress.Parse(_options.BindAddress);
    }

    public bool IsAvailable => _ready && _udpClient is not null;

    public AddressFamily AddressFamily => _bindAddress.AddressFamily;

    public Task<int> SendAsync(IPEndPoint target, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        var client = _udpClient
            ?? throw new InvalidOperationException("UDP echo socket is not bound yet.");

        if (target.AddressFamily != _bindAddress.AddressFamily)
            throw new InvalidOperationException(
                $"UDP echo socket is bound to {_bindAddress.AddressFamily} but probe target is " +
                $"{target.AddressFamily}; allocate a fresh client for cross-family sends.");

        return client.SendAsync(data, target, ct).AsTask();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation("UDP Echo Service disabled via configuration.");
            return;
        }

        using var udpClient = new UdpClient(new IPEndPoint(_bindAddress, _options.Port));
        _udpClient = udpClient;
        _ready = true;
        _logger.LogInformation("UDP Echo Service listening on {Address}:{Port}", _bindAddress, _options.Port);

        try
        {
        while (!stoppingToken.IsCancellationRequested)
        {
            IPEndPoint? lastRemote = null;
            try
            {
                var receiveStarted = Stopwatch.GetTimestamp();
                var result = await udpClient.ReceiveAsync(stoppingToken);
                var receiveCompleted = Stopwatch.GetTimestamp();

                var data = result.Buffer;
                var remoteEp = result.RemoteEndPoint;
                lastRemote = remoteEp;

                _logger.LogDebug("UDP recv {Bytes}B from {Endpoint}", data.Length, remoteEp);

                // Logging must never break the echo path.
                await TryLogPacketAsync(data, remoteEp, receiveStarted, receiveCompleted, stoppingToken);

                await udpClient.SendAsync(data, data.Length, remoteEp);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UDP echo error");
                await TryLogFailureAsync("UDP receive/send", lastRemote, ex, stoppingToken);
            }
        }

        _logger.LogInformation("UDP Echo Service stopped");
        }
        finally
        {
            // Block IUdpProbeSink callers as soon as the receive loop exits;
            // UdpClient is about to be disposed by the using statement.
            _ready = false;
            _udpClient = null;
        }
    }

    private async Task TryLogPacketAsync(
        byte[] payload,
        IPEndPoint remoteEndpoint,
        long receiveStartedTicks,
        long receiveCompletedTicks,
        CancellationToken ct)
    {
        try
        {
            var elapsedMs = Stopwatch.GetElapsedTime(receiveStartedTicks, receiveCompletedTicks).TotalMilliseconds;
            var serviceHandleNs = MonotonicTime.ElapsedNs(receiveStartedTicks, receiveCompletedTicks);
            var recvMonotonicNs = MonotonicTime.TicksToNs(receiveStartedTicks);
            var remoteString = remoteEndpoint.ToString();
            var runId = await _runResolver.ResolveAsync(remoteString, ct);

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
                ServiceName = EchoServiceNames.Udp,
                Protocol = TransportProtocol.Udp,
                LocalEndpoint = $"{_bindAddress}:{_options.Port}",
                RemoteEndpoint = remoteString,
                PayloadLength = payload.Length,
                Payload = payload.ToArray(),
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
            _logger.LogWarning(ex, "Failed to persist UDP packet");
        }
    }

    private async Task TryLogFailureAsync(string stage, IPEndPoint? remoteEndpoint, Exception exception, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
            return;

        try
        {
            var runId = remoteEndpoint is null
                ? null
                : await _runResolver.ResolveAsync(remoteEndpoint.ToString()!, ct);
            var failure = FailureRecordFactory.FromException(
                EchoServiceNames.Udp, TransportProtocol.Udp, remoteEndpoint, stage, exception, runId);
            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch (Exception logEx)
        {
            _logger.LogDebug(logEx, "Failed to persist UDP failure record for {Remote}", remoteEndpoint);
        }
    }
}
