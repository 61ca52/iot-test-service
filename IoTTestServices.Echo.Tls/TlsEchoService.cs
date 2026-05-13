using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Core.Services;
using IoTTestServices.Core.Storage;
using IoTTestServices.Core.Tls;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IoTTestServices.Echo.Tls;

/// <summary>
/// TLS echo service. Reflects each chunk of decrypted stream data and records the
/// exchange. Picks between RSA and ECC certificates by peeking at the ClientHello
/// before the SslStream handshake, and enables static-RSA suites on Linux for
/// constrained NB-IoT modems (BC660K-GL).
/// </summary>
public sealed class TlsEchoService : BackgroundService
{
    private const int PeekBufferSize = 4096;
    private const int ReadBufferSize = 8192;

    private readonly ILogger<TlsEchoService> _logger;
    private readonly TlsEchoOptions _options;
    private readonly IPacketStore _packetStore;
    private readonly IRunResolver _runResolver;
    private readonly IPAddress _bindAddress;

    public TlsEchoService(
        ILogger<TlsEchoService> logger,
        IOptions<TlsEchoOptions> options,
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
            _logger.LogInformation("TLS Echo Service disabled via configuration.");
            return;
        }

        X509Certificate2? rsaCert;
        X509Certificate2? eccCert = null;

        try
        {
            if (File.Exists(_options.RsaCertPath))
            {
                rsaCert = X509CertificateLoader.LoadPkcs12FromFile(_options.RsaCertPath, _options.RsaCertPassword, X509KeyStorageFlags.Exportable);
                _logger.LogInformation("Loaded RSA TLS certificate from {Path}", _options.RsaCertPath);
            }
            else
            {
                rsaCert = ServerCertificateUtilities.GenerateSelfSigned("IoTTestServices-TLS", useEcc: false);
                _logger.LogWarning("Generated self-signed RSA TLS certificate (testing only)");
            }

            if (!string.IsNullOrEmpty(_options.EccCertPath) && File.Exists(_options.EccCertPath))
            {
                eccCert = X509CertificateLoader.LoadPkcs12FromFile(_options.EccCertPath, _options.EccCertPassword, X509KeyStorageFlags.Exportable);
                _logger.LogInformation("Loaded ECC TLS certificate from {Path} (ST87M01 compatible)", _options.EccCertPath);
            }
            else if (!string.IsNullOrEmpty(_options.EccCertPath))
            {
                _logger.LogWarning("ECC certificate not found at {Path}, ECC-only clients may fail", _options.EccCertPath);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load/generate TLS certificate");
            return;
        }

        _logger.LogInformation(
            "TLS certificate stack: RSA={RsaSubject}, ECC={EccSubject}, PreferEcc={PreferEcc}, LegacyCiphers={Legacy}",
            rsaCert.Subject,
            eccCert?.Subject ?? "(none)",
            _options.PreferEcc,
            _options.EnableLegacyCiphers);

        var listener = new TcpListener(_bindAddress, _options.Port);
        listener.Start();
        _logger.LogInformation("TLS Echo Service listening on {Address}:{Port}", _bindAddress, _options.Port);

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
                _logger.LogError(ex, "TLS accept error");
                await TryLogFailureAsync("TLS accept", null, ex, stoppingToken);
            }
        }

        listener.Stop();
        rsaCert.Dispose();
        eccCert?.Dispose();
        _logger.LogInformation("TLS Echo Service stopped");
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
            _logger.LogDebug("TLS client connecting from {Endpoint}", endpoint);

            var (selectedCert, alternateCert, reason, needsLegacyCiphers, offeredSuites, helloVersion) =
                PeekAndSelectCertificate(client.Client, endpoint, rsaCert, eccCert);

            _logger.LogInformation(
                "TLS cert selection for {Endpoint}: {Reason} -> {CertType}, legacyCiphers={Legacy}",
                endpoint, reason, ServerCertificateUtilities.GetCertType(selectedCert), needsLegacyCiphers);

            var (success, sslStream) = await TryHandshakeAsync(
                client, endpoint, selectedCert, needsLegacyCiphers, offeredSuites, helloVersion, ct);

            if (!success)
            {
                // TCP stream is already consumed (ClientHello bytes gone, partial
                // handshake records exchanged); client must reconnect for the
                // alternate cert to be tried via ClientHello inspection.
                if (alternateCert != null)
                {
                    _logger.LogWarning(
                        "TLS handshake failed for {Endpoint} with {CertType} cert. " +
                        "Alternate {AltCertType} cert available; will be tried on reconnect.",
                        endpoint,
                        ServerCertificateUtilities.GetCertType(selectedCert),
                        ServerCertificateUtilities.GetCertType(alternateCert));
                }
                else
                {
                    _logger.LogWarning(
                        "TLS handshake failed for {Endpoint} with {CertType} cert (no alternate cert available)",
                        endpoint, ServerCertificateUtilities.GetCertType(selectedCert));
                }

                return;
            }

            if (sslStream is null)
                return;

            await using (sslStream)
            {
                await RunEchoLoopAsync(sslStream, endpoint, ct);
            }

            _logger.LogDebug("TLS client disconnected from {Endpoint}", endpoint);
        }
    }

    // Peeks the socket, parses the ClientHello, picks a cert plus a legacy-cipher flag.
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
                return (defaultCert, defaultAlt, "Empty peek (client disconnected?)", false, null, null);

            if (!TlsClientHelloParser.TryParse(peekBuffer.AsSpan(0, peeked), out var hello))
                return (defaultCert, defaultAlt, "Could not parse ClientHello", false, null, null);

            var suites = hello.CipherSuites;
            var helloVersion = HandshakeTelemetry.FormatClientHelloVersion(hello.VersionMajor, hello.VersionMinor);
            _logger.LogInformation("TLS ClientHello from {Endpoint}: v{Major}.{Minor}, {Desc}",
                endpoint, hello.VersionMajor, hello.VersionMinor, CipherSuiteClassifier.Describe(suites));
            _logger.LogDebug("TLS ClientHello suites for {Endpoint}: {All}",
                endpoint, CipherSuiteClassifier.FormatAllSuites(suites));

            var hasEcdsa = CipherSuiteClassifier.HasEcdsaSuites(suites);
            var hasRsa = CipherSuiteClassifier.HasRsaSuites(suites);
            var onlyStaticRsa = CipherSuiteClassifier.HasOnlyStaticRsaSuites(suites);

            // RSA-only client (BC660K-GL).
            if (hasRsa && !hasEcdsa)
            {
                var legacy = onlyStaticRsa && _options.EnableLegacyCiphers;
                return (rsaCert, eccCert, $"RSA-only client (staticOnly={onlyStaticRsa})", legacy, suites, helloVersion);
            }

            // ECDSA-only client (ST87M01).
            if (hasEcdsa && !hasRsa)
            {
                if (eccCert != null)
                    return (eccCert, rsaCert, "ECDSA-only client", false, suites, helloVersion);

                return (rsaCert, null, "ECDSA-only client but no ECC cert, trying RSA", false, suites, helloVersion);
            }

            // Client supports both; honour PreferEcc.
            if (_options.PreferEcc && eccCert != null)
                return (eccCert, rsaCert, "Both supported, preferring ECC", false, suites, helloVersion);

            return (rsaCert, eccCert, "Both supported, using RSA", false, suites, helloVersion);
        }
        catch (SocketException ex)
        {
            _logger.LogDebug(ex, "TLS peek failed for {Endpoint} (socket error), using default cert", endpoint);
            return (defaultCert, defaultAlt, $"Peek socket error: {ex.SocketErrorCode}", false, null, null);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "TLS peek failed for {Endpoint}, using default cert", endpoint);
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

            // CipherSuitesPolicy is Linux-only (OpenSSL backend)
            if (needsLegacyCiphers && OperatingSystem.IsLinux())
            {
                sslOptions.CipherSuitesPolicy = ServerCertificateUtilities.BuildLegacyCipherSuitesPolicy();
                _logger.LogInformation(
                    "TLS enabling legacy cipher suites for {Endpoint} (static RSA for BC660K-GL compatibility)",
                    endpoint);
            }

            try
            {
                await sslStream.AuthenticateAsServerAsync(sslOptions, ct);
            }
            catch (AuthenticationException authEx) when (!ct.IsCancellationRequested)
            {
                _logger.LogWarning(authEx, "TLS handshake failed for {Endpoint} with {CertType} cert",
                    endpoint, ServerCertificateUtilities.GetCertType(cert));
                var detail = ServerCertificateUtilities.BuildHandshakeFailureDetail(cert, offeredSuites, needsLegacyCiphers);
                await TryLogFailureAsync("TLS handshake (AuthenticateAsServer)", endpoint, authEx, ct, detail);
                await TryLogHandshakeFailureAsync(endpoint, startedUtc, handshakeStart, cert, needsLegacyCiphers,
                    offeredSuites, helloVersion, "failed", authEx, detail, ct);
                await sslStream.DisposeAsync();
                return (false, null);
            }
            catch (IOException ioEx) when (!ct.IsCancellationRequested)
            {
                _logger.LogWarning(ioEx, "TLS handshake IO failure for {Endpoint}", endpoint);
                await TryLogFailureAsync("TLS handshake (IO)", endpoint, ioEx, ct);
                await TryLogHandshakeFailureAsync(endpoint, startedUtc, handshakeStart, cert, needsLegacyCiphers,
                    offeredSuites, helloVersion, "failed", ioEx, null, ct);
                await sslStream.DisposeAsync();
                return (false, null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "TLS handshake error for {Endpoint}", endpoint);
                await TryLogFailureAsync("TLS handshake (unexpected)", endpoint, ex, ct);
                await TryLogHandshakeFailureAsync(endpoint, startedUtc, handshakeStart, cert, needsLegacyCiphers,
                    offeredSuites, helloVersion, "failed", ex, null, ct);
                await sslStream.DisposeAsync();
                return (false, null);
            }

            var handshakeMs = Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds;
            _logger.LogInformation(
                "TLS handshake complete for {Endpoint}: protocol={Protocol}, cipher={Cipher}, certType={CertType}, duration={DurationMs:F3}ms",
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
            // Setup-time errors (GetStream / SslStream allocation / cipher policy
            // build) bypass the inner catches. Without persisting a handshake row
            // they'd silently disappear from the dashboard and run summary,
            // skewing the cross-modem failure denominator. Mirror the inner branches.
            _logger.LogError(ex, "TLS handshake setup error for {Endpoint}", endpoint);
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
                ServiceName = EchoServiceNames.Tls,
                Protocol = TransportProtocol.Tls,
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
            _logger.LogDebug(ex, "Failed to persist TLS handshake success record");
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
                ServiceName = EchoServiceNames.Tls,
                Protocol = TransportProtocol.Tls,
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
            _logger.LogDebug(ex, "Failed to persist TLS handshake failure record");
        }
    }

    private async Task RunEchoLoopAsync(SslStream sslStream, EndPoint? endpoint, CancellationToken ct)
    {
        var buffer = new byte[ReadBufferSize];
        var totalBytes = 0L;
        var packetCount = 0L;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var readStart = Stopwatch.GetTimestamp();
                var bytesRead = await sslStream.ReadAsync(buffer, ct);
                var readEnd = Stopwatch.GetTimestamp();

                if (bytesRead == 0)
                    break; // client disconnected

                _logger.LogDebug("TLS recv {Bytes}B from {Endpoint}", bytesRead, endpoint);

                totalBytes += bytesRead;
                packetCount += 1;

                await TryLogPacketAsync(
                    buffer.AsSpan(0, bytesRead).ToArray(), endpoint, readStart, readEnd, ct);

                await sslStream.WriteAsync(buffer.AsMemory(0, bytesRead), ct);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "TLS client error for {Endpoint}", endpoint);
            await TryLogFailureAsync("TLS read/write", endpoint, ex, ct);
        }

        _logger.LogInformation(
            "TLS client session summary for {Endpoint}: {Packets} packets, {Bytes} bytes total",
            endpoint, packetCount, totalBytes);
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
                ServiceName = EchoServiceNames.Tls,
                Protocol = TransportProtocol.Tls,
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
            _logger.LogWarning(ex, "Failed to persist TLS packet");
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
                EchoServiceNames.Tls, TransportProtocol.Tls, remoteEndpoint, stage, exception, runId);

            if (detail != null)
                failure.Detail = detail;

            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch (Exception logEx)
        {
            _logger.LogDebug(logEx, "Failed to persist TLS failure record for {Remote}", remoteEndpoint);
        }
    }
}
