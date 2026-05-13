using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Core.Services;
using IoTTestServices.Core.Storage;
using IoTTestServices.Core.Tls;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IoTTestServices.Mirror.Https;

/// <summary>
/// HTTPS mirror service. Parses the request line and headers, returns a plain-text
/// mirror response describing the request and the negotiated TLS session, and records
/// the exchange in the shared packet store. Uses the same ClientHello-peek
/// certificate selection as <see cref="Echo.Tls.TlsEchoService"/>.
/// </summary>
public sealed class HttpsMirrorService : BackgroundService
{
    private const int PeekBufferSize = 4096;

    private readonly ILogger<HttpsMirrorService> _logger;
    private readonly HttpsMirrorOptions _options;
    private readonly IPacketStore _packetStore;
    private readonly IRunResolver _runResolver;
    private readonly IPAddress _bindAddress;

    public HttpsMirrorService(
        ILogger<HttpsMirrorService> logger,
        IOptions<HttpsMirrorOptions> options,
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
            _logger.LogInformation("HTTPS Mirror Service disabled via configuration.");
            return;
        }

        X509Certificate2? rsaCert;
        X509Certificate2? eccCert = null;

        try
        {
            if (File.Exists(_options.RsaCertPath))
            {
                rsaCert = X509CertificateLoader.LoadPkcs12FromFile(_options.RsaCertPath, _options.RsaCertPassword, X509KeyStorageFlags.Exportable);
                _logger.LogInformation("Loaded RSA HTTPS certificate from {Path}", _options.RsaCertPath);
            }
            else
            {
                rsaCert = ServerCertificateUtilities.GenerateSelfSigned("IoTTestServices-HTTPS", useEcc: false);
                _logger.LogWarning("Generated self-signed RSA HTTPS certificate (testing only)");
            }

            if (!string.IsNullOrEmpty(_options.EccCertPath) && File.Exists(_options.EccCertPath))
            {
                eccCert = X509CertificateLoader.LoadPkcs12FromFile(_options.EccCertPath, _options.EccCertPassword, X509KeyStorageFlags.Exportable);
                _logger.LogInformation("Loaded ECC HTTPS certificate from {Path} (ST87M01 compatible)", _options.EccCertPath);
            }
            else if (!string.IsNullOrEmpty(_options.EccCertPath))
            {
                _logger.LogWarning("ECC certificate not found at {Path}, ECC-only clients may fail", _options.EccCertPath);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load/generate HTTPS certificate");
            return;
        }

        _logger.LogInformation(
            "HTTPS certificate stack: RSA={RsaSubject}, ECC={EccSubject}, PreferEcc={PreferEcc}, LegacyCiphers={Legacy}",
            rsaCert.Subject,
            eccCert?.Subject ?? "(none)",
            _options.PreferEcc,
            _options.EnableLegacyCiphers);

        var listener = new TcpListener(_bindAddress, _options.Port);
        listener.Start();
        _logger.LogInformation("HTTPS Mirror Service listening on {Address}:{Port}", _bindAddress, _options.Port);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(stoppingToken);
                _ = HandleClientAsync(client, rsaCert, eccCert, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "HTTPS accept error");
                await TryLogFailureAsync("HTTPS accept", null, ex, stoppingToken);
            }
        }

        listener.Stop();
        rsaCert.Dispose();
        eccCert?.Dispose();
        _logger.LogInformation("HTTPS Mirror Service stopped");
    }

    private async Task HandleClientAsync(
        TcpClient client,
        X509Certificate2 rsaCert,
        X509Certificate2? eccCert,
        CancellationToken ct)
    {
        using (client)
        {
            var endpoint = client.Client.RemoteEndPoint;
            _logger.LogDebug("HTTPS client connecting from {Endpoint}", endpoint);

            var (selectedCert, alternateCert, reason, needsLegacyCiphers, offeredSuites, helloVersion) =
                PeekAndSelectCertificate(client.Client, endpoint, rsaCert, eccCert);

            _logger.LogInformation(
                "HTTPS cert selection for {Endpoint}: {Reason} -> {CertType}, legacyCiphers={Legacy}",
                endpoint, reason, ServerCertificateUtilities.GetCertType(selectedCert), needsLegacyCiphers);

            var (success, sslStream) = await TryHandshakeAsync(
                client, endpoint, selectedCert, needsLegacyCiphers, offeredSuites, helloVersion, ct);

            if (!success)
            {
                if (alternateCert != null)
                {
                    _logger.LogWarning(
                        "HTTPS handshake failed for {Endpoint} with {CertType} cert. " +
                        "Alternate {AltCertType} cert available; will be tried on reconnect.",
                        endpoint,
                        ServerCertificateUtilities.GetCertType(selectedCert),
                        ServerCertificateUtilities.GetCertType(alternateCert));
                }
                else
                {
                    _logger.LogWarning(
                        "HTTPS handshake failed for {Endpoint} with {CertType} cert (no alternate cert available)",
                        endpoint, ServerCertificateUtilities.GetCertType(selectedCert));
                }

                return;
            }

            if (sslStream is null)
                return;

            await using (sslStream)
            {
                await HandleHttpRequestAsync(sslStream, endpoint, ct);
            }

            _logger.LogDebug("HTTPS client disconnected from {Endpoint}", endpoint);
        }
    }

    private (X509Certificate2 selected, X509Certificate2? alternate, string reason, bool needsLegacy, int[]? suites, string? helloVersion)
        PeekAndSelectCertificate(
            Socket socket,
            EndPoint? endpoint,
            X509Certificate2 rsaCert,
            X509Certificate2? eccCert)
    {
        var defaultCert = (_options.PreferEcc && eccCert != null) ? eccCert : rsaCert;
        var defaultAlt = (_options.PreferEcc && eccCert != null) ? rsaCert : eccCert;

        try
        {
            var peekBuffer = new byte[PeekBufferSize];
            var peeked = socket.Receive(peekBuffer, SocketFlags.Peek);

            if (peeked == 0)
                return (defaultCert, defaultAlt, "Empty peek", false, null, null);

            if (!TlsClientHelloParser.TryParse(peekBuffer.AsSpan(0, peeked), out var hello))
                return (defaultCert, defaultAlt, "Could not parse ClientHello", false, null, null);

            var suites = hello.CipherSuites;
            var helloVersion = HandshakeTelemetry.FormatClientHelloVersion(hello.VersionMajor, hello.VersionMinor);
            _logger.LogInformation("HTTPS ClientHello from {Endpoint}: {Desc}",
                endpoint, CipherSuiteClassifier.Describe(suites));
            _logger.LogDebug("HTTPS ClientHello suites for {Endpoint}: {All}",
                endpoint, CipherSuiteClassifier.FormatAllSuites(suites));

            var hasEcdsa = CipherSuiteClassifier.HasEcdsaSuites(suites);
            var hasRsa = CipherSuiteClassifier.HasRsaSuites(suites);
            var onlyStaticRsa = CipherSuiteClassifier.HasOnlyStaticRsaSuites(suites);

            if (hasRsa && !hasEcdsa)
            {
                var legacy = onlyStaticRsa && _options.EnableLegacyCiphers;
                return (rsaCert, eccCert, $"RSA-only client (staticOnly={onlyStaticRsa})", legacy, suites, helloVersion);
            }

            if (hasEcdsa && !hasRsa)
            {
                if (eccCert != null)
                    return (eccCert, rsaCert, "ECDSA-only client", false, suites, helloVersion);
                return (rsaCert, null, "ECDSA-only client but no ECC cert", false, suites, helloVersion);
            }

            if (_options.PreferEcc && eccCert != null)
                return (eccCert, rsaCert, "Both supported, preferring ECC", false, suites, helloVersion);

            return (rsaCert, eccCert, "Both supported, using RSA", false, suites, helloVersion);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "HTTPS peek failed for {Endpoint}, using default cert", endpoint);
            return (defaultCert, defaultAlt, $"Peek error: {ex.GetType().Name}", false, null, null);
        }
    }

    private async Task<(bool success, SslStream? stream)> TryHandshakeAsync(
        TcpClient client,
        EndPoint? endpoint,
        X509Certificate2 cert,
        bool needsLegacyCiphers,
        int[]? offeredSuites,
        string? helloVersion,
        CancellationToken ct)
    {
        var startedUtc = DateTime.UtcNow;
        var handshakeStart = Stopwatch.GetTimestamp();

        try
        {
            var netStream = client.GetStream();
            var sslStream = new SslStream(netStream, leaveInnerStreamOpen: true);

            var sslOptions = new SslServerAuthenticationOptions
            {
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ServerCertificateSelectionCallback = (_, _) => cert,
            };

            if (needsLegacyCiphers && OperatingSystem.IsLinux())
            {
                sslOptions.CipherSuitesPolicy = ServerCertificateUtilities.BuildLegacyCipherSuitesPolicy();
                _logger.LogInformation("HTTPS enabling legacy cipher suites for {Endpoint}", endpoint);
            }

            try
            {
                await sslStream.AuthenticateAsServerAsync(sslOptions, ct);
            }
            catch (AuthenticationException authEx) when (!ct.IsCancellationRequested)
            {
                _logger.LogWarning(authEx, "HTTPS handshake failed for {Endpoint} with {CertType}",
                    endpoint, ServerCertificateUtilities.GetCertType(cert));
                var detail = ServerCertificateUtilities.BuildHandshakeFailureDetail(cert, offeredSuites, needsLegacyCiphers);
                await TryLogFailureAsync("HTTPS handshake (AuthenticateAsServer)", endpoint, authEx, ct, detail);
                await TryLogHandshakeFailureAsync(endpoint, startedUtc, handshakeStart, cert, needsLegacyCiphers,
                    offeredSuites, helloVersion, "failed", authEx, detail, ct);
                await sslStream.DisposeAsync();
                return (false, null);
            }
            catch (IOException ioEx) when (!ct.IsCancellationRequested)
            {
                _logger.LogWarning(ioEx, "HTTPS handshake IO failure for {Endpoint}", endpoint);
                await TryLogFailureAsync("HTTPS handshake (IO)", endpoint, ioEx, ct);
                await TryLogHandshakeFailureAsync(endpoint, startedUtc, handshakeStart, cert, needsLegacyCiphers,
                    offeredSuites, helloVersion, "failed", ioEx, null, ct);
                await sslStream.DisposeAsync();
                return (false, null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "HTTPS handshake error for {Endpoint}", endpoint);
                await TryLogFailureAsync("HTTPS handshake (unexpected)", endpoint, ex, ct);
                await TryLogHandshakeFailureAsync(endpoint, startedUtc, handshakeStart, cert, needsLegacyCiphers,
                    offeredSuites, helloVersion, "failed", ex, null, ct);
                await sslStream.DisposeAsync();
                return (false, null);
            }

            var handshakeMs = Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds;
            _logger.LogInformation(
                "HTTPS handshake complete for {Endpoint}: protocol={Protocol}, cipher={Cipher}, certType={CertType}, duration={DurationMs:F3}ms",
                endpoint,
                sslStream.SslProtocol,
                sslStream.NegotiatedCipherSuite,
                ServerCertificateUtilities.GetCertType(sslStream.LocalCertificate),
                handshakeMs);

            await TryLogHandshakeSuccessAsync(endpoint, startedUtc, handshakeMs, sslStream, cert, needsLegacyCiphers,
                offeredSuites, helloVersion, ct);

            return (true, sslStream);
        }
        catch (OperationCanceledException)
        {
            return (false, null);
        }
        catch (Exception ex)
        {
            // Same as TlsEchoService: setup-time failures (GetStream, SslStream
            // allocation, CipherSuitesPolicy) bypass the inner catches; mirror
            // here so they show up in the handshakes table and run summary.
            _logger.LogError(ex, "HTTPS handshake setup error for {Endpoint}", endpoint);
            await TryLogHandshakeFailureAsync(endpoint, startedUtc, handshakeStart, cert, needsLegacyCiphers,
                offeredSuites, helloVersion, "failed", ex, ex.Message, ct);
            return (false, null);
        }
    }

    private async Task TryLogHandshakeSuccessAsync(
        EndPoint? endpoint,
        DateTime startedUtc,
        double durationMs,
        SslStream sslStream,
        X509Certificate2 cert,
        bool needsLegacyCiphers,
        int[]? offeredSuites,
        string? helloVersion,
        CancellationToken ct)
    {
        try
        {
            var remoteString = endpoint?.ToString() ?? string.Empty;
            var runId = remoteString.Length == 0 ? null : await _runResolver.ResolveAsync(remoteString, ct);
            var negotiatedId = (int)sslStream.NegotiatedCipherSuite;

            var record = new HandshakeRecord
            {
                StartedUtc = startedUtc,
                CompletedUtc = startedUtc.AddMilliseconds(durationMs),
                DurationMs = durationMs,
                ServiceName = EchoServiceNames.Https,
                Protocol = TransportProtocol.Https,
                RemoteEndpoint = remoteString,
                Outcome = "success",
                ClientHelloVersion = helloVersion,
                OfferedCipherCount = offeredSuites?.Length,
                OfferedCiphersJson = HandshakeTelemetry.CiphersToJson(offeredSuites),
                NegotiatedProtocol = HandshakeTelemetry.NormalizeProtocolName(sslStream.SslProtocol.ToString()),
                NegotiatedCipherSuite = HandshakeTelemetry.NormalizeCipherSuiteName(negotiatedId),
                NegotiatedCipherSuiteId = negotiatedId,
                ServerCertType = ServerCertificateUtilities.GetCertType(sslStream.LocalCertificate),
                LegacyCipherUsed = needsLegacyCiphers,
                RunId = runId
            };
            await _packetStore.AddHandshakeAsync(record, ct);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to persist HTTPS handshake success record");
        }
    }

    private async Task TryLogHandshakeFailureAsync(
        EndPoint? endpoint,
        DateTime startedUtc,
        long handshakeStartTicks,
        X509Certificate2 cert,
        bool needsLegacyCiphers,
        int[]? offeredSuites,
        string? helloVersion,
        string outcome,
        Exception exception,
        string? detail,
        CancellationToken ct)
    {
        try
        {
            var durationMs = Stopwatch.GetElapsedTime(handshakeStartTicks).TotalMilliseconds;
            var remoteString = endpoint?.ToString() ?? string.Empty;
            var runId = remoteString.Length == 0 ? null : await _runResolver.ResolveAsync(remoteString, ct);

            var record = new HandshakeRecord
            {
                StartedUtc = startedUtc,
                CompletedUtc = null,
                DurationMs = durationMs,
                ServiceName = EchoServiceNames.Https,
                Protocol = TransportProtocol.Https,
                RemoteEndpoint = remoteString,
                Outcome = outcome,
                ClientHelloVersion = helloVersion,
                OfferedCipherCount = offeredSuites?.Length,
                OfferedCiphersJson = HandshakeTelemetry.CiphersToJson(offeredSuites),
                ServerCertType = ServerCertificateUtilities.GetCertType(cert),
                LegacyCipherUsed = needsLegacyCiphers,
                FailureDetail = detail ?? exception.Message,
                RunId = runId
            };
            await _packetStore.AddHandshakeAsync(record, ct);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to persist HTTPS handshake failure record");
        }
    }

    private async Task HandleHttpRequestAsync(SslStream sslStream, EndPoint? endpoint, CancellationToken ct)
    {
        try
        {
            using var reader = new StreamReader(sslStream, Encoding.UTF8, leaveOpen: true);

            var requestLine = await reader.ReadLineAsync(ct);
            if (string.IsNullOrEmpty(requestLine))
                return;

            var headers = new List<string>();
            string? line;
            while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync(ct)))
            {
                headers.Add(line);
            }

            var certType = ServerCertificateUtilities.GetCertType(sslStream.LocalCertificate);

            _logger.LogDebug(
                "HTTPS {RequestLine} from {Endpoint} with {HeaderCount} headers over {Protocol}",
                requestLine, endpoint, headers.Count, sslStream.SslProtocol);

            var explicitRunId = RunHeaders.TryReadRunId(headers);
            var runId = endpoint is null
                ? explicitRunId
                : await _runResolver.ResolveExplicitAsync(explicitRunId, endpoint.ToString()!, ct);

            await TryLogPacketAsync(requestLine, headers, endpoint, sslStream.SslProtocol.ToString(), certType, runId, ct);

            var response = new StringBuilder();
            response.AppendLine("HTTP/1.1 200 OK");
            response.AppendLine("Content-Type: text/plain");
            response.AppendLine("Connection: close");
            response.AppendLine();
            response.AppendLine("=== HTTPS Mirror Service ===");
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
            response.AppendLine($"TLS Protocol: {sslStream.SslProtocol}");
            response.AppendLine($"Cipher Suite: {sslStream.NegotiatedCipherSuite}");
            response.AppendLine($"Certificate Type: {certType}");
            response.AppendLine($"Time: {DateTime.UtcNow:O}");

            await sslStream.WriteAsync(Encoding.UTF8.GetBytes(response.ToString()), ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "HTTPS client error for {Endpoint}", endpoint);
            await TryLogFailureAsync("HTTPS read/write", endpoint, ex, ct);
        }
    }

    private async Task TryLogPacketAsync(
        string requestLine,
        IReadOnlyList<string> headers,
        EndPoint? remoteEndpoint,
        string tlsProtocol,
        string certType,
        long? runId,
        CancellationToken ct)
    {
        try
        {
            var payloadBuilder = new StringBuilder();
            payloadBuilder.AppendLine(requestLine);
            foreach (var h in headers)
            {
                payloadBuilder.AppendLine(h);
            }
            payloadBuilder.AppendLine($"TLS: {tlsProtocol}");
            payloadBuilder.AppendLine($"CertType: {certType}");

            var payloadBytes = Encoding.UTF8.GetBytes(payloadBuilder.ToString());

            var record = new PacketRecord
            {
                TimestampUtc = DateTime.UtcNow,
                ServiceName = EchoServiceNames.Https,
                Protocol = TransportProtocol.Https,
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
            _logger.LogWarning(ex, "Failed to persist HTTPS request");
        }
    }

    private async Task TryLogFailureAsync(
        string stage,
        EndPoint? remoteEndpoint,
        Exception exception,
        CancellationToken ct,
        string? detail = null)
    {
        if (ct.IsCancellationRequested)
            return;

        try
        {
            var runId = remoteEndpoint is null
                ? null
                : await _runResolver.ResolveAsync(remoteEndpoint.ToString()!, ct);
            var failure = FailureRecordFactory.FromException(
                EchoServiceNames.Https, TransportProtocol.Https, remoteEndpoint, stage, exception, runId);

            if (detail != null)
                failure.Detail = detail;

            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch (Exception logEx)
        {
            _logger.LogDebug(logEx, "Failed to persist HTTPS failure record for {Remote}", remoteEndpoint);
        }
    }
}
