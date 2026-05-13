using System.Net;
using System.Net.Sockets;
using System.Text;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Core.Services;
using IoTTestServices.Core.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IoTTestServices.Mirror.Http;

/// <summary>
/// HTTP mirror service. Parses the request line and headers, returns a plain-text
/// mirror response describing them, and records the exchange in the shared packet store.
/// </summary>
public sealed class HttpMirrorService : BackgroundService
{
    private readonly ILogger<HttpMirrorService> _logger;
    private readonly HttpMirrorOptions _options;
    private readonly IPacketStore _packetStore;
    private readonly IRunResolver _runResolver;
    private readonly IPAddress _bindAddress;

    public HttpMirrorService(
        ILogger<HttpMirrorService> logger,
        IOptions<HttpMirrorOptions> options,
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
            _logger.LogInformation("HTTP Mirror Service disabled via configuration.");
            return;
        }

        var listener = new TcpListener(_bindAddress, _options.Port);
        listener.Start();
        _logger.LogInformation("HTTP Mirror Service listening on {Address}:{Port}", _bindAddress, _options.Port);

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
                _logger.LogError(ex, "HTTP accept error");
                await TryLogFailureAsync("HTTP accept", null, ex, stoppingToken);
            }
        }

        listener.Stop();
        _logger.LogInformation("HTTP Mirror Service stopped");
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            var endpoint = client.Client.RemoteEndPoint;
            _logger.LogDebug("HTTP client connected from {Endpoint}", endpoint);

            try
            {
                await using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);

                var requestLine = await reader.ReadLineAsync(ct);
                if (string.IsNullOrEmpty(requestLine))
                {
                    await TryLogFailureAsync("HTTP request parse", endpoint, "Empty request line", ct);
                    return;
                }

                var headers = new List<string>();
                string? line;
                while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync(ct)))
                {
                    headers.Add(line);
                }

                _logger.LogDebug("HTTP {RequestLine} from {Endpoint} ({HeaderCount} hdr)",
                    requestLine, endpoint, headers.Count);

                var explicitRunId = RunHeaders.TryReadRunId(headers);
                var runId = endpoint is null
                    ? explicitRunId
                    : await _runResolver.ResolveExplicitAsync(explicitRunId, endpoint.ToString()!, ct);

                await TryLogPacketAsync(requestLine, headers, endpoint, runId, ct);

                var response = new StringBuilder();
                response.AppendLine("HTTP/1.1 200 OK");
                response.AppendLine("Content-Type: text/plain");
                response.AppendLine("Connection: close");
                response.AppendLine();
                response.AppendLine("=== HTTP Mirror Service ===");
                response.AppendLine();
                response.AppendLine($"Request: {requestLine}");
                response.AppendLine();
                response.AppendLine("Headers:");
                foreach (var header in headers)
                {
                    response.AppendLine($"  {header}");
                }
                response.AppendLine();
                response.AppendLine($"Remote Endpoint: {endpoint}");
                response.AppendLine($"Time: {DateTime.UtcNow:O}");

                await stream.WriteAsync(Encoding.UTF8.GetBytes(response.ToString()), ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "HTTP client error for {Endpoint}", endpoint);
                await TryLogFailureAsync("HTTP handling", endpoint, ex, ct);
            }

            _logger.LogDebug("HTTP client disconnected from {Endpoint}", endpoint);
        }
    }

    private async Task TryLogPacketAsync(
        string requestLine,
        IReadOnlyList<string> headers,
        EndPoint? remoteEndpoint,
        long? runId,
        CancellationToken ct)
    {
        try
        {
            var payloadText = requestLine + "\n" + string.Join("\n", headers);
            var payloadBytes = Encoding.UTF8.GetBytes(payloadText);

            var record = new PacketRecord
            {
                TimestampUtc = DateTime.UtcNow,
                ServiceName = EchoServiceNames.Http,
                Protocol = TransportProtocol.Http,
                LocalEndpoint = $"{_bindAddress}:{_options.Port}",
                RemoteEndpoint = remoteEndpoint?.ToString() ?? string.Empty,
                PayloadLength = payloadBytes.Length,
                Payload = payloadBytes,
                ApproximateRttMs = null,
                RunId = runId
            };

            await _packetStore.AddAsync(record, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to persist HTTP request");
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
                EchoServiceNames.Http, TransportProtocol.Http, remoteEndpoint, stage, exception, runId);
            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch (Exception logEx)
        {
            _logger.LogDebug(logEx, "Failed to persist HTTP failure record for {Remote}", remoteEndpoint);
        }
    }

    private async Task TryLogFailureAsync(string stage, EndPoint? remoteEndpoint, string message, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
            return;

        try
        {
            var runId = remoteEndpoint is null
                ? null
                : await _runResolver.ResolveAsync(remoteEndpoint.ToString()!, ct);
            var failure = FailureRecordFactory.FromMessage(
                EchoServiceNames.Http, TransportProtocol.Http, remoteEndpoint, stage, message, runId: runId);
            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch (Exception logEx)
        {
            _logger.LogDebug(logEx, "Failed to persist HTTP failure record for {Remote}", remoteEndpoint);
        }
    }
}
