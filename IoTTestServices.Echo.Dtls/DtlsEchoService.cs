using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using System.Buffers.Binary;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Core.Services;
using IoTTestServices.Core.Storage;
using IoTTestServices.Core.Tls;

using X509CertificateRequest = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace IoTTestServices.Echo.Dtls;

/// <summary>
/// DTLS echo service. Decrypts DTLS 1.0/1.2 datagrams, echoes the cleartext back,
/// and records successes plus handshake failures. Picks an RSA or ECC server cert
/// from the ClientHello cipher suites with best-effort fallback after handshake
/// failure. Caches and retransmits the final handshake flight (CCS + Finished)
/// for clients that miss it (RFC 6347 §4.2.4).
/// </summary>
public sealed class DtlsEchoService : BackgroundService
{
    private const int HandshakeTimeoutMs = 60_000;  // slow NB-IoT handshakes
    private const int SessionIdleTimeoutMs = 120_000;
    private const int MaxDatagramSize = 4096;       // aggregated/large DTLS records
    private const int SocketBufferSize = 512 * 1024;

    private readonly ILogger<DtlsEchoService> _logger;
    private readonly DtlsEchoOptions _options;
    private readonly IPacketStore _packetStore;
    private readonly IRunResolver _runResolver;
    private readonly ConcurrentDictionary<string, DtlsClientSession> _sessions = new();
    private readonly ConcurrentDictionary<string, long> _hvrSeqByRemote = new();

    // Records which cert type recently failed for each remote so the next attempt
    // can try the alternate. Cipher capability flags prevent switching to a cert
    // the client cannot use (e.g. ECC for a static-RSA-only client).
    private readonly ConcurrentDictionary<string, FallbackOverride> _fallbackOverrides = new();

    private sealed record FallbackOverride(bool UsedEcc, DateTime FailedAtUtc, bool ClientHasRsa, bool ClientHasEcdsa);
    private static readonly TimeSpan FallbackCooldown = TimeSpan.FromMinutes(5);

    private readonly object _cookieLock = new();
    private byte[] _cookieSecret = RandomNumberGenerator.GetBytes(32);
    private DateTime _cookieSecretExpiresUtc = DateTime.MinValue;

    private Socket? _udpSocket;
    private readonly object _socketSendLock = new();
    private X509Certificate2? _rsaCert;
    private X509Certificate2? _eccCert;

    private long _totalPacketsReceived;
    private long _totalPacketsDispatched;

    public DtlsEchoService(
        ILogger<DtlsEchoService> logger,
        IOptions<DtlsEchoOptions> options,
        IPacketStore packetStore,
        IRunResolver runResolver)
    {
        _logger = logger;
        _options = options.Value;
        _packetStore = packetStore;
        _runResolver = runResolver;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation("DTLS Echo Service disabled via configuration.");
            return;
        }

        try
        {
            _rsaCert = LoadOrGenerateCertificate(_options.RsaCertPath, _options.RsaCertPassword, useEcc: false);
            _logger.LogInformation("Loaded RSA DTLS certificate: Subject={Subject}", _rsaCert.Subject);

            if (!string.IsNullOrEmpty(_options.EccCertPath) && File.Exists(_options.EccCertPath))
            {
                _eccCert = X509CertificateLoader.LoadPkcs12FromFile(_options.EccCertPath, _options.EccCertPassword, X509KeyStorageFlags.Exportable);
                _logger.LogInformation("Loaded ECC DTLS certificate: Subject={Subject} (ST87M01 compatible)", _eccCert.Subject);
            }
            else if (!string.IsNullOrEmpty(_options.EccCertPath))
            {
                _logger.LogWarning("ECC certificate not found at {Path}, ECDSA-only clients may fail", _options.EccCertPath);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load DTLS certificate");
            return;
        }

        var bindAddress = IPAddress.Parse(_options.BindAddress);
        _udpSocket = new Socket(bindAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        _udpSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udpSocket.ReceiveBufferSize = Math.Max(_udpSocket.ReceiveBufferSize, SocketBufferSize);
        _udpSocket.SendBufferSize = Math.Max(_udpSocket.SendBufferSize, SocketBufferSize);

        if (bindAddress.AddressFamily == AddressFamily.InterNetworkV6)
        {
            _udpSocket.DualMode = true;
        }

        _udpSocket.Bind(new IPEndPoint(bindAddress, _options.Port));

        var localEp = (IPEndPoint)_udpSocket.LocalEndPoint!;
        _logger.LogInformation("DTLS Echo Service listening on {Address}:{Port} (MTU={Mtu})", localEp.Address, localEp.Port, _options.Mtu);

        _ = CleanupSessionsAsync(stoppingToken);

        if (_options.EnableSelfTest && !string.IsNullOrEmpty(_options.SelfTestScript))
        {
            _ = RunStartupSelfTestAsync(_options.SelfTestScript, stoppingToken);
        }

        await RunReceiveLoopAsync(stoppingToken);

        _logger.LogInformation("DTLS Echo Service shutting down, closing {Count} sessions", _sessions.Count);
        foreach (var session in _sessions.Values)
        {
            session.Dispose();
        }
        _sessions.Clear();

        _udpSocket.Dispose();
        _rsaCert?.Dispose();
        _eccCert?.Dispose();
        _logger.LogInformation("DTLS Echo Service stopped");
    }

    private async Task RunReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = new byte[MaxDatagramSize];
        EndPoint remoteEp = _udpSocket!.AddressFamily == AddressFamily.InterNetworkV6
            ? new IPEndPoint(IPAddress.IPv6Any, 0)
            : new IPEndPoint(IPAddress.Any, 0);

        _logger.LogInformation("Receive loop started, waiting for datagrams...");

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await _udpSocket!.ReceiveFromAsync(buffer, SocketFlags.None, remoteEp, ct);
                var remote = (IPEndPoint)result.RemoteEndPoint;
                var datagram = buffer.AsSpan(0, result.ReceivedBytes).ToArray();

                var pktNum = Interlocked.Increment(ref _totalPacketsReceived);
                LogDatagram("RECV", remote, datagram, pktNum);
                await DispatchDatagramAsync(remote, datagram, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (SocketException ex)
            {
                _logger.LogWarning("Socket error {Code}: {Error}", ex.SocketErrorCode, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Receive loop error");
            }
        }

        _logger.LogInformation("Receive loop ended. Total packets received: {Count}", _totalPacketsReceived);
    }

    private async Task DispatchDatagramAsync(IPEndPoint remote, byte[] datagram, CancellationToken ct)
    {
        var sessionKey = GetSessionKey(remote);
        Interlocked.Increment(ref _totalPacketsDispatched);

        // Live-session fast path
        if (_sessions.TryGetValue(sessionKey, out var existingSession))
        {
            if (existingSession.IsAlive)
            {
                // Replace sessions stuck in handshake past 45 s; BouncyCastle may
                // be blocked waiting for a response that will never arrive.
                if (!existingSession.HandshakeCompleted && existingSession.Age.TotalSeconds > 45)
                {
                    _logger.LogWarning(
                        "Replacing stale handshake session for {Remote} (age={Age:F0}s)",
                        remote, existingSession.Age.TotalSeconds);
                    _sessions.TryRemove(sessionKey, out _);
                    existingSession.Dispose();
                    // fall through and create a new session
                }
                else
                {
                    if (IsClientHello(datagram))
                    {
                        if (existingSession.HandshakeCompleted)
                        {
                            // Client missed our CCS+Finished. Retransmit the last
                            // flight; enqueueing would confuse BouncyCastle's
                            // post-handshake state and trigger a fatal alert.
                            _logger.LogWarning(
                                "ClientHello from {Remote} after handshake complete (client missed CCS+Finished); retransmitting last flight",
                                remote);
                            existingSession.RetransmitLastFlight();
                            return;
                        }

                        // Throttle ClientHello retransmits during the handshake;
                        // each one re-sends the full ServerHello flight, which can
                        // overflow a constrained NB-IoT modem's RX buffer.
                        if (!existingSession.ShouldAcceptClientHelloRetransmit())
                        {
                            _logger.LogDebug(
                                "Throttling ClientHello retransmit for {Remote} (throttle interval {Ms}ms)",
                                remote, DtlsClientSession.ClientHelloRetransmitMinIntervalMs);
                            return;
                        }
                    }

                    _logger.LogDebug("Dispatching {Len}B to existing session {Remote}", datagram.Length, remote);
                    existingSession.EnqueueDatagram(datagram);
                    return;
                }
            }
            else
            {
                // dead session; drop and replace
                _sessions.TryRemove(sessionKey, out _);
                existingSession.Dispose();
                _logger.LogDebug("Removed dead session for {Remote}", remote);
            }
        }

        var helloVerifyValidated = false;
        if (_options.EnableHelloVerifyRequest &&
            DtlsRecordParser.TryParseClientHello(datagram, out var clientHello))
        {
            var cookieSecret = GetCookieSecret();
            var cookie = DtlsHelloVerify.ComputeCookie(cookieSecret, remote);
            var cookieValid = clientHello.Cookie.Length > 0 &&
                              DtlsHelloVerify.CookieEquals(cookie, clientHello.Cookie.Span);
            helloVerifyValidated = cookieValid;

            _logger.LogInformation(
                "ClientHello from {Remote}: msgSeq={MsgSeq}, cookieLen={CookieLen}, cookieValid={CookieValid}",
                remote, clientHello.MessageSequence, clientHello.Cookie.Length, cookieValid);

            if (!cookieValid)
            {
                if (_hvrSeqByRemote.ContainsKey(sessionKey))
                {
                    _logger.LogWarning(
                        "{Remote}: Client ignored HelloVerifyRequest; falling back to no-cookie handshake.",
                        remote);

                    _hvrSeqByRemote.TryRemove(sessionKey, out _);
                    // continue to normal session creation; do not send another HVR
                }
                else
                {
                    var recordSeq = _hvrSeqByRemote.AddOrUpdate(
                        sessionKey,
                        _ => 0,
                        (_, prev) => prev + 1);
                    const ushort serverMsgSeq = 0;
                    var hvr = DtlsHelloVerify.BuildHelloVerifyRequest(
                        clientHello.VersionMajor,
                        clientHello.VersionMinor,
                        serverMsgSeq,
                        cookie,
                        recordSeq);

                    _logger.LogInformation(
                        "Sending HelloVerifyRequest to {Remote} (cookieLen={CookieLen}, serverMsgSeq={MsgSeq}, recordSeq={RecordSeq})",
                        remote, cookie.Length, serverMsgSeq, recordSeq);
                    LogDatagram("SEND-HVR", remote, hvr);

                    try
                    {
                        lock (_socketSendLock)
                        {
                            _udpSocket!.SendTo(hvr, SocketFlags.None, remote);
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Failed to send HelloVerifyRequest to {Remote}", remote);
                    }

                    return;
                }
            }

            if (cookieValid)
            {
                _logger.LogDebug("Valid DTLS cookie from {Remote} (len={Len}), proceeding to session", remote, clientHello.Cookie.Length);
            }
            else
            {
                _logger.LogDebug("Proceeding without valid cookie for {Remote} (len={Len}) after compat fallback", remote, clientHello.Cookie.Length);
            }
            _hvrSeqByRemote.TryRemove(sessionKey, out _);
        }

        // Pick cert by client's offered cipher suites.
        var selectedCert = SelectCertificateForClient(datagram);
        var certType = selectedCert == _eccCert ? "ECC" : "RSA";

        // Best-effort fallback: if the most recent handshake failed with this cert
        // type, try the alternate, but only when the client's cipher suites are
        // compatible with it.
        if (_fallbackOverrides.TryGetValue(sessionKey, out var fallback)
            && (DateTime.UtcNow - fallback.FailedAtUtc) < FallbackCooldown)
        {
            var failedWithEcc = fallback.UsedEcc;
            var wouldUseEcc = selectedCert == _eccCert;

            if (failedWithEcc == wouldUseEcc)
            {
                // Normal selection would pick the cert that just failed; consider switching.
                var alternateIsEcc = !wouldUseEcc;
                var alternateCert = alternateIsEcc ? _eccCert : _rsaCert;

                // refuse to switch to a cert the client cannot use
                if (alternateIsEcc && !fallback.ClientHasEcdsa)
                {
                    _logger.LogInformation(
                        "Best-effort fallback skipped for {Remote}: client offers no ECDSA suites, staying with RSA",
                        remote);
                }
                else if (!alternateIsEcc && !fallback.ClientHasRsa)
                {
                    _logger.LogInformation(
                        "Best-effort fallback skipped for {Remote}: client offers no RSA suites, staying with ECC",
                        remote);
                }
                else if (alternateCert != null)
                {
                    var prevType = certType;
                    selectedCert = alternateCert;
                    certType = selectedCert == _eccCert ? "ECC" : "RSA";
                    _logger.LogWarning(
                        "Best-effort fallback active for {Remote}: overriding {PrevCert} -> {NewCert} (previous handshake failed {AgoSeconds:F0}s ago)",
                        remote, prevType, certType, (DateTime.UtcNow - fallback.FailedAtUtc).TotalSeconds);
                }
            }

            // consume override to avoid looping between certs
            _fallbackOverrides.TryRemove(sessionKey, out _);
        }

        _logger.LogInformation("Selected {CertType} certificate for {Remote}", certType, remote);

        var isEcc = selectedCert == _eccCert;
        var hasAlternate = isEcc ? _rsaCert != null : _eccCert != null;
        var session = new DtlsClientSession(
            sessionKey,
            remote,
            _udpSocket!,
            _socketSendLock,
            selectedCert,
            datagram,
            _logger,
            _packetStore,
            _runResolver,
            _options,
            HandshakeTimeoutMs,
            RemoveSession,
            eccEnabled: isEcc,
            hasAlternateCert: hasAlternate);

        if (_sessions.TryAdd(sessionKey, session))
        {
            if (helloVerifyValidated)
                session.MarkHelloVerifyUsed();
            _logger.LogInformation("New session created for {Remote}", remote);
            // background-run the session so the receive loop stays unblocked
            _ = Task.Run(() => session.RunAsync(ct));
        }
        else
        {
            // race: another thread created the session
            session.Dispose();
            if (_sessions.TryGetValue(sessionKey, out var existing))
            {
                _logger.LogDebug("Dispatching {Len} bytes to concurrent session {Remote}", datagram.Length, remote);
                existing.EnqueueDatagram(datagram);
            }
        }
    }

    private byte[] GetCookieSecret()
    {
        lock (_cookieLock)
        {
            var now = DateTime.UtcNow;
            if (_cookieSecretExpiresUtc <= now)
            {
                var rotationMinutes = Math.Max(1, _options.CookieSecretRotationMinutes);
                _cookieSecret = RandomNumberGenerator.GetBytes(32);
                _cookieSecretExpiresUtc = now.AddMinutes(rotationMinutes);
                _logger.LogDebug("Rotated DTLS cookie secret (expires at {Expires:O})", _cookieSecretExpiresUtc);
            }

            return _cookieSecret;
        }
    }

    private static string GetSessionKey(IPEndPoint remote)
    {
        var addr = remote.Address;
        if (addr.IsIPv4MappedToIPv6)
        {
            addr = addr.MapToIPv4();
        }

        return new IPEndPoint(addr, remote.Port).ToString();
    }

    private void RemoveSession(string sessionKey, DtlsClientSession session)
    {
        if (_sessions.TryGetValue(sessionKey, out var existing) && ReferenceEquals(existing, session))
        {
            _sessions.TryRemove(sessionKey, out _);
            _logger.LogDebug("Session removed for {Session} ({Remote})", session.SessionId, sessionKey);
        }

        // Handshake never completed and both cert types exist: record the failure
        // so the next attempt tries the other cert. Capability flags below
        // prevent switching to a cert the client cannot use.
        if (!session.HandshakeCompleted && _rsaCert != null && _eccCert != null)
        {
            var suites = session.ClientCipherSuites;
            var clientHasRsa = suites != null && CipherSuiteClassifier.HasRsaSuites(suites);
            var clientHasEcdsa = suites != null && CipherSuiteClassifier.HasEcdsaSuites(suites);

            _fallbackOverrides[sessionKey] = new FallbackOverride(session.UsedEccCert, DateTime.UtcNow, clientHasRsa, clientHasEcdsa);
            var triedType = session.UsedEccCert ? "ECC" : "RSA";
            var nextType = session.UsedEccCert ? "RSA" : "ECC";
            _logger.LogWarning(
                "Best-effort fallback: {Remote} handshake failed with {Tried} cert, next attempt will try {Next} (clientHasRsa={HasRsa}, clientHasEcdsa={HasEcdsa})",
                sessionKey, triedType, nextType, clientHasRsa, clientHasEcdsa);
        }
        else if (session.HandshakeCompleted)
        {
            // success clears any pending fallback
            _fallbackOverrides.TryRemove(sessionKey, out _);
        }
    }

    private async Task CleanupSessionsAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(30_000, ct);

            var now = DateTime.UtcNow;
            foreach (var kvp in _sessions.ToArray())
            {
                var session = kvp.Value;
                var idleMs = (now - session.LastActivity).TotalMilliseconds;

                if (!session.IsAlive || idleMs > SessionIdleTimeoutMs)
                {
                    if (_sessions.TryRemove(kvp.Key, out var removed))
                    {
                        var reason = !removed.IsAlive ? "session dead" : $"idle timeout ({idleMs / 1000:F0}s)";
                        _logger.LogDebug("Session cleanup ({Reason}): {Remote}", reason, kvp.Key);

                        // log idle timeouts as failures so stuck connections show on the dashboard
                        if (idleMs > SessionIdleTimeoutMs)
                        {
                            try
                            {
                                var runId = await _runResolver.ResolveAsync(kvp.Key, ct);
                                var failure = FailureRecordFactory.FromMessage(
                                    EchoServiceNames.Dtls,
                                    TransportProtocol.Dtls,
                                    null, // remote not held as IPEndPoint here
                                    "Session idle timeout",
                                    $"Session {kvp.Key} cleaned up after {idleMs / 1000:F0}s idle",
                                    $"Remote: {kvp.Key}\nLast activity: {session.LastActivity:O}\nIdle duration: {idleMs / 1000:F1}s\nTimeout threshold: {SessionIdleTimeoutMs / 1000}s",
                                    runId: runId);
                                failure.RemoteEndpoint = kvp.Key;
                                await _packetStore.AddFailureAsync(failure, ct);
                            }
                            catch { }
                        }

                        removed.Dispose();
                    }
                }
            }

            // purge expired fallback overrides
            var expiredKeys = _fallbackOverrides
                .Where(kvp => (now - kvp.Value.FailedAtUtc) > FallbackCooldown)
                .Select(kvp => kvp.Key)
                .ToList();
            foreach (var key in expiredKeys)
            {
                _fallbackOverrides.TryRemove(key, out _);
            }
        }
    }

    private async Task RunStartupSelfTestAsync(string scriptPath, CancellationToken ct)
    {
        // give the server a moment to come up before probing
        await Task.Delay(3000, ct);

        if (!File.Exists(scriptPath))
        {
            _logger.LogDebug("Self-test script not found at {Path}, skipping", scriptPath);
            return;
        }

        _logger.LogInformation("Running startup self-test: {Script}", scriptPath);

        try
        {
            using var process = new Process();
            process.StartInfo = new ProcessStartInfo
            {
                FileName = "/bin/bash",
                Arguments = $"\"{scriptPath}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                Environment =
                {
                    ["DTLS_HOST"] = "127.0.0.1",
                    ["DTLS_PORT"] = _options.Port.ToString()
                }
            };

            process.Start();

            var output = await process.StandardOutput.ReadToEndAsync(ct);
            var error = await process.StandardError.ReadToEndAsync(ct);

            await process.WaitForExitAsync(ct);

            if (process.ExitCode == 0)
            {
                _logger.LogInformation("Self-test PASSED:\n{Output}", output.Trim());
            }
            else
            {
                _logger.LogWarning("Self-test FAILED (exit code {Code}):\n{Output}\n{Error}",
                    process.ExitCode, output.Trim(), error.Trim());
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Self-test failed to execute");
        }
    }

    private void LogDatagram(string direction, IPEndPoint endpoint, byte[] data, long? packetNum = null)
    {
        var pktPrefix = packetNum.HasValue ? $"[pkt#{packetNum}] " : "";

        if (data.Length < 13)
        {
            _logger.LogWarning("{Pkt}{Dir} {Endpoint}: Truncated datagram ({Len} bytes)",
                pktPrefix, direction, endpoint, data.Length);
            return;
        }

        var contentType = (DtlsContentType)data[0];
        var version = FormatVersion(data[1], data[2]);
        var epoch = (data[3] << 8) | data[4];
        var seqHi = (data[5] << 8) | data[6];
        var seqLo = (data[7] << 24) | (data[8] << 16) | (data[9] << 8) | data[10];
        var length = (data[11] << 8) | data[12];

        var sb = new StringBuilder();
        sb.Append($"{pktPrefix}{direction} {endpoint}: {contentType}, {version}, epoch={epoch}, seq={seqHi:X4}{seqLo:X8}, len={length}");

        // Parse handshake message type if applicable
        if (contentType == DtlsContentType.Handshake && data.Length >= 14)
        {
            var hsType = (DtlsHandshakeType)data[13];
            sb.Append($", hs={hsType}");
        }
        else if (contentType == DtlsContentType.ApplicationData)
        {
            sb.Append(" [APPLICATION DATA - post-handshake]");
        }

        _logger.LogInformation(sb.ToString());
    }

    // epoch-0 ClientHello sniff; no full parse needed
    private static bool IsClientHello(byte[] datagram) =>
        datagram.Length >= 14 &&
        datagram[0] == (byte)DtlsContentType.Handshake &&
        datagram[3] == 0 && datagram[4] == 0 && // epoch 0
        datagram[13] == (byte)DtlsHandshakeType.ClientHello;

    private static string FormatVersion(byte major, byte minor) => (major, minor) switch
    {
        (0xFE, 0xFF) => "DTLS1.0",
        (0xFE, 0xFD) => "DTLS1.2",
        _ => $"v{major:X2}.{minor:X2}"
    };

    private readonly record struct ClientHelloInfo(
        byte VersionMajor,
        byte VersionMinor,
        ushort MessageSequence,
        ReadOnlyMemory<byte> ClientRandom,
        ReadOnlyMemory<byte> Cookie,
        int[] CipherSuites);

    private static class DtlsRecordParser
    {
        private const int RecordHeaderLength = 13;
        private const int HandshakeHeaderLength = 12;

        public static bool TryParseClientHello(byte[] datagram, out ClientHelloInfo info)
        {
            info = default;

            if (datagram.Length < RecordHeaderLength + HandshakeHeaderLength + 34) // record + handshake header + version/random
            {
                return false;
            }

            if (datagram[0] != (byte)DtlsContentType.Handshake)
            {
                return false;
            }

            // only initial ClientHello (epoch 0, unfragmented)
            if (datagram[3] != 0 || datagram[4] != 0)
            {
                return false;
            }

            var handshakeOffset = RecordHeaderLength;
            if (datagram[handshakeOffset] != (byte)DtlsHandshakeType.ClientHello)
            {
                return false;
            }

            var handshakeLength = ReadUint24(datagram, handshakeOffset + 1);
            if (handshakeLength < 34)
            {
                return false;
            }
            var messageSeq = ReadUint16(datagram, handshakeOffset + 4);
            var fragmentOffset = ReadUint24(datagram, handshakeOffset + 6);
            var fragmentLength = ReadUint24(datagram, handshakeOffset + 9);

            if (fragmentOffset != 0 || fragmentLength == 0)
            {
                return false;
            }

            var recordLength = ReadUint16(datagram, 11);
            var available = Math.Min(recordLength, fragmentLength);
            var bodyOffset = handshakeOffset + HandshakeHeaderLength;
            if (datagram.Length < bodyOffset + available || available < 34)
            {
                return false;
            }

            var span = datagram.AsSpan(bodyOffset, available);
            var idx = 0;
            var versionMajor = span[idx++];
            var versionMinor = span[idx++];
            var clientRandom = span.Slice(idx, 32).ToArray();
            idx += 32;

            if (span.Length <= idx)
            {
                return false;
            }

            var sessionIdLen = span[idx++];
            if (span.Length < idx + sessionIdLen + 1)
            {
                return false;
            }

            idx += sessionIdLen;
            var cookieLen = span[idx++];
            if (span.Length < idx + cookieLen)
            {
                return false;
            }

            var cookie = span.Slice(idx, cookieLen).ToArray();
            idx += cookieLen;

            // cipher suites: needed for cert selection
            int[] cipherSuites = Array.Empty<int>();
            if (span.Length >= idx + 2)
            {
                var cipherSuitesLen = ReadUint16(span, idx);
                idx += 2;
                if (span.Length >= idx + cipherSuitesLen && cipherSuitesLen >= 2)
                {
                    var suiteCount = cipherSuitesLen / 2;
                    cipherSuites = new int[suiteCount];
                    for (var i = 0; i < suiteCount; i++)
                    {
                        cipherSuites[i] = ReadUint16(span, idx + i * 2);
                    }
                }
            }

            info = new ClientHelloInfo(versionMajor, versionMinor, messageSeq, clientRandom, cookie, cipherSuites);
            return true;
        }

        private static ushort ReadUint16(ReadOnlySpan<byte> buffer, int offset) =>
            (ushort)((buffer[offset] << 8) | buffer[offset + 1]);

        private static int ReadUint24(ReadOnlySpan<byte> buffer, int offset) =>
            (buffer[offset] << 16) | (buffer[offset + 1] << 8) | buffer[offset + 2];
    }

    private static class DtlsHelloVerify
    {
        private const int CookieLength = 20;
        private const int RecordHeaderLength = 13;
        private const int HandshakeHeaderLength = 12;

        public static byte[] ComputeCookie(byte[] secret, IPEndPoint remote)
        {
            var addr = remote.Address;
            if (addr.IsIPv4MappedToIPv6)
            {
                addr = addr.MapToIPv4();
            }

            var addressBytes = addr.GetAddressBytes();
            var input = new byte[addressBytes.Length + 2];
            Buffer.BlockCopy(addressBytes, 0, input, 0, addressBytes.Length);
            BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(addressBytes.Length, 2), (ushort)remote.Port);

            using var hmac = new HMACSHA256(secret);
            var hash = hmac.ComputeHash(input);
            return hash.AsSpan(0, CookieLength).ToArray();
        }

        public static bool CookieEquals(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual) =>
            expected.Length > 0 &&
            expected.Length == actual.Length &&
            CryptographicOperations.FixedTimeEquals(expected, actual);

        public static byte[] BuildHelloVerifyRequest(byte versionMajor, byte versionMinor, ushort messageSeq, ReadOnlySpan<byte> cookie, long recordSequence)
        {
            var bodyLength = 3 + cookie.Length;
            var handshakeLength = HandshakeHeaderLength + bodyLength;
            var buffer = new byte[RecordHeaderLength + handshakeLength];

            var offset = 0;
            buffer[offset++] = (byte)DtlsContentType.Handshake;
            buffer[offset++] = versionMajor;
            buffer[offset++] = versionMinor;
            buffer[offset++] = 0;
            buffer[offset++] = 0;

            Span<byte> seqBuf = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(seqBuf, (ulong)recordSequence);
            seqBuf[^6..].CopyTo(buffer.AsSpan(offset, 6));
            offset += 6;

            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), (ushort)handshakeLength);
            offset += 2;

            buffer[offset++] = (byte)DtlsHandshakeType.HelloVerifyRequest;
            WriteUint24(buffer.AsSpan(offset, 3), bodyLength);
            offset += 3;

            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), messageSeq);
            offset += 2;

            // Fragment offset
            buffer[offset++] = 0;
            buffer[offset++] = 0;
            buffer[offset++] = 0;

            WriteUint24(buffer.AsSpan(offset, 3), bodyLength);
            offset += 3;

            buffer[offset++] = versionMajor;
            buffer[offset++] = versionMinor;
            buffer[offset++] = (byte)cookie.Length;
            cookie.CopyTo(buffer.AsSpan(offset));

            return buffer;
        }

        private static void WriteUint24(Span<byte> destination, int value)
        {
            destination[0] = (byte)((value >> 16) & 0xFF);
            destination[1] = (byte)((value >> 8) & 0xFF);
            destination[2] = (byte)(value & 0xFF);
        }
    }

    // Picks RSA or ECC based on the client's offered cipher suites.
    private X509Certificate2 SelectCertificateForClient(byte[] datagram)
    {
        // Default to RSA; ECC when PreferEcc and available.
        var defaultCert = (_options.PreferEcc && _eccCert != null) ? _eccCert : _rsaCert!;

        if (!DtlsRecordParser.TryParseClientHello(datagram, out var clientHello))
        {
            _logger.LogDebug("Could not parse ClientHello for cert selection, using default");
            return defaultCert;
        }

        var cipherSuites = clientHello.CipherSuites;
        if (cipherSuites.Length == 0)
        {
            _logger.LogDebug("No cipher suites in ClientHello, using default cert");
            return defaultCert;
        }

        var hasEcdsa = CipherSuiteClassifier.HasEcdsaSuites(cipherSuites);
        var hasRsa = CipherSuiteClassifier.HasRsaSuites(cipherSuites);
        var onlyStaticRsa = CipherSuiteClassifier.HasOnlyStaticRsaSuites(cipherSuites);
        var desc = CipherSuiteClassifier.Describe(cipherSuites);

        _logger.LogInformation("ClientHello cipher analysis: {Desc}, staticRsaOnly={OnlyStaticRsa}", desc, onlyStaticRsa);
        _logger.LogDebug("ClientHello suites: {All}", CipherSuiteClassifier.FormatAllSuites(cipherSuites));

        // RSA-only client (BC660K-GL with static-RSA suites only).
        if (hasRsa && !hasEcdsa)
        {
            if (onlyStaticRsa)
                _logger.LogInformation("Client offers only static-RSA (BC660K-GL pattern), selecting RSA cert");
            return _rsaCert!;
        }

        // ECDSA-only client (ST87M01).
        if (hasEcdsa && !hasRsa)
        {
            if (_eccCert != null)
            {
                _logger.LogInformation("ECDSA-only client (likely ST87M01), selecting ECC cert");
                return _eccCert;
            }
            _logger.LogWarning("Client wants ECDSA but no ECC cert available, trying RSA");
            return _rsaCert!;
        }

        // Both supported; honour PreferEcc.
        if (hasEcdsa && hasRsa)
        {
            if (_options.PreferEcc && _eccCert != null)
            {
                _logger.LogDebug("Client supports both, preferring ECC");
                return _eccCert;
            }
            _logger.LogDebug("Client supports both, using RSA");
            return _rsaCert!;
        }

        return defaultCert;
    }

    private X509Certificate2 LoadOrGenerateCertificate(string certPath, string? password, bool useEcc)
    {
        X509Certificate2 cert;

        if (File.Exists(certPath))
        {
            cert = X509CertificateLoader.LoadPkcs12FromFile(certPath, password, X509KeyStorageFlags.Exportable);
            _logger.LogInformation("Loaded certificate from {Path}", certPath);
        }
        else
        {
            _logger.LogWarning("Certificate not found at {Path}, generating self-signed", certPath);
            cert = GenerateSelfSignedCertificate(useEcc);
        }

        LogCertificateDetails(cert);
        return cert;
    }

    private X509Certificate2 GenerateSelfSignedCertificate(bool useEcc)
    {
        X509CertificateRequest req;
        var subjectSuffix = useEcc ? "-ECC" : "";
        var subject = new X500DistinguishedName($"CN=IoTTestServices-DTLS{subjectSuffix},O=IoTTestServices,C=LU");

        if (useEcc)
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            req = new X509CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);

            // KeyUsage: digitalSignature + keyAgreement (ECDHE_ECDSA)
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement,
                critical: true));

            AddCommonExtensions(req);

            var cert = req.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(1));

            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
        }
        else
        {
            using var rsa = RSA.Create(2048);
            req = new X509CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            // KeyUsage: digitalSignature + keyEncipherment (required for RSA TLS server)
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.KeyAgreement,
                critical: true));

            AddCommonExtensions(req);

            var cert = req.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(1));

            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
        }
    }

    private static void AddCommonExtensions(X509CertificateRequest req)
    {
        // EKU: serverAuth
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") },
            critical: false));

        // BasicConstraints: not a CA
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(
            certificateAuthority: false,
            hasPathLengthConstraint: false,
            pathLengthConstraint: 0,
            critical: true));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName("localhost");
        sanBuilder.AddDnsName("iot-test-services");
        sanBuilder.AddIpAddress(IPAddress.Parse("127.0.0.1"));
        sanBuilder.AddIpAddress(IPAddress.Parse("10.64.0.2"));
        req.CertificateExtensions.Add(sanBuilder.Build());
    }

    private void LogCertificateDetails(X509Certificate2 cert)
    {
        _logger.LogInformation("Certificate: Subject={Subject}, Issuer={Issuer}",
            cert.Subject, cert.Issuer);
        _logger.LogInformation("Certificate: Valid {From} to {To}",
            cert.NotBefore.ToString("yyyy-MM-dd"), cert.NotAfter.ToString("yyyy-MM-dd"));
        _logger.LogInformation("Certificate: Thumbprint (SHA1)={Thumbprint}",
            cert.Thumbprint);
        _logger.LogInformation("Certificate: Serial={Serial}",
            cert.SerialNumber);

        // PEM dump for client configuration
        var pemCert = Convert.ToBase64String(cert.RawData);
        _logger.LogDebug("Certificate PEM (for client CA config):\n-----BEGIN CERTIFICATE-----\n{Cert}\n-----END CERTIFICATE-----",
            string.Join("\n", Enumerable.Range(0, (pemCert.Length + 63) / 64)
                .Select(i => pemCert.Substring(i * 64, Math.Min(64, pemCert.Length - i * 64)))));
    }

    private enum DtlsContentType : byte
    {
        ChangeCipherSpec = 20,
        Alert = 21,
        Handshake = 22,
        ApplicationData = 23,
        Heartbeat = 25
    }

    private enum DtlsHandshakeType : byte
    {
        HelloRequest = 0,
        ClientHello = 1,
        ServerHello = 2,
        HelloVerifyRequest = 3,
        Certificate = 11,
        ServerKeyExchange = 12,
        CertificateRequest = 13,
        ServerHelloDone = 14,
        CertificateVerify = 15,
        ClientKeyExchange = 16,
        Finished = 20
    }
}

/// <summary>
/// Owns one DTLS client's lifetime: drives the handshake, runs the post-handshake
/// echo loop, tracks state for failure diagnostics, and removes itself from the
/// parent service's session map when finished.
/// </summary>
internal sealed class DtlsClientSession : IDisposable
{
    private readonly Guid _sessionId = Guid.NewGuid();
    private readonly string _sessionKey;
    private readonly IPEndPoint _remote;
    private readonly Socket _socket;
    private readonly object _socketSendLock;
    private readonly X509Certificate2 _cert;
    private readonly ILogger _logger;
    private readonly IPacketStore _packetStore;
    private readonly IRunResolver _runResolver;
    private readonly DtlsEchoOptions _options;
    private readonly BlockingCollection<byte[]> _incomingQueue = new(100);
    private readonly CancellationTokenSource _cts = new();
    private readonly DateTime _createdAt = DateTime.UtcNow;
    private readonly Action<string, DtlsClientSession> _onSessionEnded;
    private readonly int _handshakeTimeoutMs;
    private readonly bool _eccEnabled;
    private readonly bool _hasAlternateCert;

    private volatile bool _isAlive = true;
    private DateTime _lastActivity = DateTime.UtcNow;
    private bool _sessionEnded;
    private volatile bool _handshakeCompleted;
    private SessionDatagramTransport? _transport; // post-handshake retransmit needs this

    // Throttle ClientHello retransmits during the handshake. Each one triggers a
    // BouncyCastle flight retransmit, which can overflow a constrained modem's
    // RX buffer. At most one accepted retransmit per interval.
    private DateTime _lastClientHelloAcceptedUtc = DateTime.UtcNow; // ctor enqueues first CH
    internal const int ClientHelloRetransmitMinIntervalMs = 3_000;

    // handshake state captured for failure diagnostics
    private string? _clientVersion;
    private int[]? _clientCipherSuites;
    private int? _selectedCipherSuite;
    private string? _handshakeState;
    private string? _negotiatedVersion;
    private readonly List<string> _receivedAlerts = new();
    private short? _lastAlertLevel;
    private string? _lastAlertDescription;

    // retransmit telemetry; persisted on the HandshakeRecord
    private int _clientHelloRetransmitCount;
    private int _postHandshakeRetransmitCount;
    private bool _helloVerifyUsed;
    private bool _handshakeRecordPersisted;

    public Guid SessionId => _sessionId;
    public bool IsAlive => _isAlive && !_cts.IsCancellationRequested;
    public DateTime LastActivity => _lastActivity;
    public bool HandshakeCompleted => _handshakeCompleted;
    public bool UsedEccCert => _eccEnabled;
    public int[]? ClientCipherSuites => _clientCipherSuites;
    public TimeSpan Age => DateTime.UtcNow - _createdAt;

    /// <summary>
    /// True when enough time has passed since the last accepted ClientHello
    /// retransmit. Used by the dispatch path to throttle BouncyCastle flight retransmits.
    /// </summary>
    public bool ShouldAcceptClientHelloRetransmit()
    {
        var now = DateTime.UtcNow;
        if ((now - _lastClientHelloAcceptedUtc).TotalMilliseconds < ClientHelloRetransmitMinIntervalMs)
        {
            return false;
        }
        _lastClientHelloAcceptedUtc = now;
        Interlocked.Increment(ref _clientHelloRetransmitCount);
        return true;
    }

    public void SetClientVersion(string version) => _clientVersion = version;
    public void SetClientCipherSuites(int[] suites) => _clientCipherSuites = suites;
    public void SetSelectedCipherSuite(int suite) => _selectedCipherSuite = suite;

    public void MarkHelloVerifyUsed() => _helloVerifyUsed = true;

    public void AddReceivedAlert(short level, short desc)
    {
        var levelStr = level == 1 ? "warning" : "fatal";
        _receivedAlerts.Add($"Alert({levelStr}: {desc})");
        _lastAlertLevel = level;
        _lastAlertDescription = desc.ToString();
    }

    // Retransmits the cached CCS+Finished records when a ClientHello arrives
    // after handshake completion (client missed the server's final flight).
    public void RetransmitLastFlight() => _transport?.RetransmitLastFlight();

    // Logs whether an alternate cert is available for retry, matching the
    // TLS/HTTPS service pattern. Called after handshake failure.
    private void LogAlternateCertAvailability()
    {
        var usedType = _eccEnabled ? "ECC" : "RSA";
        var altType = _eccEnabled ? "RSA" : "ECC";
        if (_hasAlternateCert)
        {
            _logger.LogWarning(
                "[{SessionId}] {Remote}: Handshake failed with {CertType} cert. " +
                "Alternate {AltCertType} cert available; will be tried on retransmit.",
                _sessionId, _remote, usedType, altType);
        }
        else
        {
            _logger.LogWarning(
                "[{SessionId}] {Remote}: Handshake failed with {CertType} cert (no alternate cert available)",
                _sessionId, _remote, usedType);
        }
    }

    public DtlsClientSession(
        string sessionKey,
        IPEndPoint remote,
        Socket socket,
        object socketSendLock,
        X509Certificate2 cert,
        byte[] initialDatagram,
        ILogger logger,
        IPacketStore packetStore,
        IRunResolver runResolver,
        DtlsEchoOptions options,
        int handshakeTimeoutMs,
        Action<string, DtlsClientSession> onSessionEnded,
        bool eccEnabled = false,
        bool hasAlternateCert = false)
    {
        _sessionKey = sessionKey;
        _remote = remote;
        _socket = socket;
        _socketSendLock = socketSendLock;
        _cert = cert;
        _logger = logger;
        _packetStore = packetStore;
        _runResolver = runResolver;
        _options = options;
        _handshakeTimeoutMs = handshakeTimeoutMs;
        _onSessionEnded = onSessionEnded;
        _eccEnabled = eccEnabled;
        _hasAlternateCert = hasAlternateCert;

        _incomingQueue.Add(initialDatagram);
        _lastActivity = DateTime.UtcNow;
        _logger.LogDebug("[{SessionId}] {Remote}: Session initialized with {Len} byte initial datagram (ECC={Ecc})", _sessionId, remote, initialDatagram.Length, eccEnabled);
    }

    public void EnqueueDatagram(byte[] data)
    {
        if (!_isAlive)
        {
            _logger.LogWarning("[{SessionId}] {Remote}: Dropping {Len} bytes - session dead", _sessionId, _remote, data.Length);
            return;
        }

        _lastActivity = DateTime.UtcNow;

        // decode the content type byte for the log line
        var packetType = "Unknown";
        if (data.Length >= 1)
        {
            var contentTypeByte = data[0];
            packetType = contentTypeByte switch
            {
                20 => "ChangeCipherSpec",
                21 => "Alert",
                22 => "Handshake",
                23 => "ApplicationData",
                _ => $"Type{contentTypeByte}"
            };
        }

        if (_incomingQueue.TryAdd(data))
        {
            _logger.LogDebug("[{SessionId}] {Remote}: Enqueued {Len} bytes ({Type}, queue size: {Size})",
                _sessionId, _remote, data.Length, packetType, _incomingQueue.Count);
        }
        else
        {
            _logger.LogWarning("[{SessionId}] {Remote}: Queue full, dropped {Len} bytes ({Type})", _sessionId, _remote, data.Length, packetType);
        }
    }

    public async Task RunAsync(CancellationToken externalCt)
    {
        // Link session CTS with the external (service) cancellation and the handshake deadline.
        using var handshakeTimeoutCts = new CancellationTokenSource();
        handshakeTimeoutCts.CancelAfter(_handshakeTimeoutMs);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(externalCt, _cts.Token, handshakeTimeoutCts.Token);
        var ct = linkedCts.Token;
        DtlsTransport? dtls = null;
        var handshakeStart = Stopwatch.GetTimestamp();
        var startedUtc = DateTime.UtcNow;

        using var handshakeTimeoutRegistration = handshakeTimeoutCts.Token.Register(() =>
        {
            if (!_sessionEnded && !_cts.IsCancellationRequested)
            {
                var elapsed = Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds;
                _logger.LogWarning("[{SessionId}] {Remote}: Handshake deadline exceeded after {Ms:F0}ms (limit {Limit}ms), cancelling session",
                    _sessionId, _remote, elapsed, _handshakeTimeoutMs);
                _cts.Cancel();
            }
        });

        try
        {
            var crypto = new BcTlsCrypto(new SecureRandom());
            var transport = new SessionDatagramTransport(
                _socket,
                _socketSendLock,
                _remote,
                _incomingQueue,
                _logger,
                ct,
                _options.Mtu,
                _options.HandshakeSendDelayMs,
                () => _handshakeCompleted,
                _options.MinRetransmitWaitMs);
            _transport = transport; // dispatch path uses this for post-handshake retransmit
            var server = new SessionTlsServer(crypto, _cert, _logger, this, _eccEnabled);
            var protocol = new DtlsServerProtocol();

            _handshakeState = "Starting";
            _logger.LogInformation("[{SessionId}] {Remote}: Starting handshake", _sessionId, _remote);

            try
            {
                _handshakeState = "Accept pending";
                dtls = protocol.Accept(server, transport);
                _handshakeCompleted = true;
                handshakeTimeoutCts.CancelAfter(Timeout.Infinite);
            }
            catch (TlsFatalAlert alert)
            {
                _isAlive = false; // mark dead so dispatch won't enqueue into this session
                _handshakeState = $"Failed: Alert {alert.AlertDescription}";
                _logger.LogWarning("[{SessionId}] {Remote}: Handshake failed with alert {Alert} ({Code})",
                    _sessionId, _remote, alert.AlertDescription, (byte)alert.AlertDescription);
                LogAlternateCertAvailability();
                _lastAlertLevel = 2;
                _lastAlertDescription = alert.AlertDescription.ToString();
                await LogFailureAsync($"Handshake alert: {alert.AlertDescription}", alert, ct);
                await PersistHandshakeAsync("failed", Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds,
                    startedUtc, completed: false, failureDetail: alert.Message, ct);
                return;
            }
            catch (TlsTimeoutException)
            {
                _isAlive = false;
                _handshakeState = "Failed: Timeout";
                var elapsedMs = Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds;
                _logger.LogWarning("[{SessionId}] {Remote}: Handshake timeout after {Ms:F0}ms", _sessionId, _remote, elapsedMs);
                LogAlternateCertAvailability();
                await LogFailureAsync("Handshake timeout", BuildTimeoutDetail(elapsedMs), ct);
                await PersistHandshakeAsync("timeout", elapsedMs, startedUtc, completed: false,
                    failureDetail: BuildTimeoutDetail(elapsedMs), ct);
                return;
            }
            catch (OperationCanceledException) when (handshakeTimeoutCts.IsCancellationRequested)
            {
                _isAlive = false;
                _handshakeState = "Failed: Timeout";
                var elapsedMs = Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds;
                _logger.LogWarning("[{SessionId}] {Remote}: Handshake cancelled by timeout after {Ms:F0}ms", _sessionId, _remote, elapsedMs);
                LogAlternateCertAvailability();
                await LogFailureAsync("Handshake timeout", BuildTimeoutDetail(elapsedMs), ct);
                await PersistHandshakeAsync("timeout", elapsedMs, startedUtc, completed: false,
                    failureDetail: BuildTimeoutDetail(elapsedMs), ct);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                _isAlive = false;
                _handshakeState = "Cancelled";
                _logger.LogInformation("[{SessionId}] {Remote}: Session cancelled during handshake", _sessionId, _remote);
                await PersistHandshakeAsync("cancelled", Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds,
                    startedUtc, completed: false, failureDetail: null, ct);
                return;
            }
            catch (Exception ex)
            {
                _isAlive = false;
                _handshakeState = $"Failed: {ex.GetType().Name}";
                _logger.LogError(ex, "[{SessionId}] {Remote}: Handshake error", _sessionId, _remote);
                LogAlternateCertAvailability();
                await LogFailureAsync("Handshake error", ex, ct);
                await PersistHandshakeAsync("failed", Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds,
                    startedUtc, completed: false, failureDetail: ex.Message, ct);
                return;
            }

            _handshakeState = "Complete";
            var handshakeMs = Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds;
            var secParams = server.NegotiatedParameters;
            _selectedCipherSuite = secParams?.CipherSuite;
            _negotiatedVersion = secParams?.NegotiatedVersion?.ToString();
            _logger.LogInformation("[{SessionId}] {Remote}: Handshake complete in {Ms:F0}ms, cipher=0x{Cipher:X4}, version={Version}",
                _sessionId, _remote, handshakeMs, secParams?.CipherSuite ?? 0, secParams?.NegotiatedVersion);

            await PersistHandshakeAsync("success", handshakeMs, startedUtc, completed: true, failureDetail: null, ct);

            // Post-handshake CCS+Finished retransmit (RFC 6347 §4.2.4). Constrained
            // NB-IoT clients may miss the server's last flight; retransmit if no
            // application data arrives within the interval.
            var buffer = new byte[dtls.GetReceiveLimit()];
            var echoCount = 0;
            var retransmitCount = _options.PostHandshakeRetransmitCount;
            var retransmitIntervalMs = Math.Max(1000, _options.PostHandshakeRetransmitIntervalMs);
            var lastFlight = transport.GetLastFlight();
            var initialPhase = retransmitCount > 0 && lastFlight.Count > 0;

            _logger.LogInformation("[{SessionId}] {Remote}: Entering echo loop, waiting for application data (timeout=30s, postHandshakeRetransmit={Retransmit})",
                _sessionId, _remote, initialPhase ? $"{retransmitCount}x@{retransmitIntervalMs}ms" : "disabled");

            // initial phase: short timeouts paired with CCS+Finished retransmits
            if (initialPhase)
            {
                for (var attempt = 0; attempt < retransmitCount && !ct.IsCancellationRequested && _isAlive; attempt++)
                {
                    try
                    {
                        _logger.LogDebug("[{SessionId}] {Remote}: Post-handshake wait {Attempt}/{Max} ({Ms}ms timeout, queue: {Q})",
                            _sessionId, _remote, attempt + 1, retransmitCount, retransmitIntervalMs, _incomingQueue.Count);

                        var phaseReadStart = Stopwatch.GetTimestamp();
                        var len = dtls.Receive(buffer, 0, buffer.Length, retransmitIntervalMs);
                        var phaseReadEnd = Stopwatch.GetTimestamp();

                        if (len > 0)
                        {
                            // got app data; client completed the handshake
                            _lastActivity = DateTime.UtcNow;
                            var payload = buffer.AsSpan(0, len).ToArray();

                            _logger.LogInformation("[{SessionId}] {Remote}: RECV app data {Len} bytes (post-handshake phase): {Preview}",
                                _sessionId, _remote, len, FormatPayloadPreview(payload));

                            await LogPacketAsync(payload, 0, phaseReadStart, phaseReadEnd, ct);
                            echoCount++;
                            dtls.Send(payload, 0, payload.Length);
                            _logger.LogInformation("[{SessionId}] {Remote}: SENT app data {Len} bytes (echo #{Count})", _sessionId, _remote, len, echoCount);
                            break; // exit retransmit phase, continue to normal echo loop
                        }
                    }
                    catch (TlsTimeoutException)
                    {
                        // no data yet; retransmit CCS+Finished
                        _logger.LogInformation("[{SessionId}] {Remote}: No application data after {Ms}ms, retransmitting CCS+Finished (attempt {A}/{Max})",
                            _sessionId, _remote, retransmitIntervalMs, attempt + 1, retransmitCount);
                        transport.RetransmitLastFlight();
                        Interlocked.Increment(ref _postHandshakeRetransmitCount);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (TlsFatalAlert alert)
                    {
                        _logger.LogWarning("[{SessionId}] {Remote}: Alert during post-handshake retransmit: {Alert}",
                            _sessionId, _remote, alert.AlertDescription);
                        await LogFailureAsync($"Post-handshake alert: {alert.AlertDescription}", alert, ct);
                        break;
                    }
                }
            }

            while (!ct.IsCancellationRequested && _isAlive)
            {
                try
                {
                    _logger.LogDebug("[{SessionId}] {Remote}: Calling dtls.Receive() (queue size: {QueueSize})",
                        _sessionId, _remote, _incomingQueue.Count);

                    var readStart = Stopwatch.GetTimestamp();
                    // 30s leaves headroom over a typical 15s client socket timeout
                    var len = dtls.Receive(buffer, 0, buffer.Length, 30000);
                    var readEnd = Stopwatch.GetTimestamp();

                    if (len <= 0)
                    {
                        continue;
                    }

                    _lastActivity = DateTime.UtcNow;
                    var payload = buffer.AsSpan(0, len).ToArray();
                    var rtt = Stopwatch.GetElapsedTime(readStart, readEnd).TotalMilliseconds;

                    _logger.LogInformation("[{SessionId}] {Remote}: RECV app data {Len} bytes (RTT: {Rtt:F1}ms): {Preview}",
                        _sessionId, _remote, len, rtt, FormatPayloadPreview(payload));

                    await LogPacketAsync(payload, rtt, readStart, readEnd, ct);
                    echoCount++;

                    _logger.LogDebug("[{SessionId}] {Remote}: Sending echo response ({Len} bytes)...", _sessionId, _remote, len);
                    dtls.Send(payload, 0, payload.Length);
                    _logger.LogInformation("[{SessionId}] {Remote}: SENT app data {Len} bytes (echo #{Count})", _sessionId, _remote, len, echoCount);
                }
                catch (TlsTimeoutException)
                {
                    _logger.LogDebug("[{SessionId}] {Remote}: Receive timeout (queue size: {QueueSize}, echoed: {Count}). Continuing...",
                        _sessionId, _remote, _incomingQueue.Count, echoCount);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    _logger.LogInformation("[{SessionId}] {Remote}: Cancellation requested, leaving echo loop", _sessionId, _remote);
                    break;
                }
                catch (TlsFatalAlert alert)
                {
                    _logger.LogWarning("[{SessionId}] {Remote}: Echo loop alert {Alert} ({Code}) after {Count} echoes",
                        _sessionId, _remote, alert.AlertDescription, (byte)alert.AlertDescription, echoCount);
                    await LogFailureAsync($"Echo loop alert: {alert.AlertDescription}", alert, ct);
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[{SessionId}] {Remote}: Echo loop error after {Count} echoes", _sessionId, _remote, echoCount);
                    await LogFailureAsync($"Echo loop error after {echoCount} echoes", ex, ct);
                    break;
                }
            }

            _logger.LogInformation("[{SessionId}] {Remote}: Session ending (echoed {Count} packets)", _sessionId, _remote, echoCount);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[{SessionId}] {Remote}: Session error", _sessionId, _remote);
            await LogFailureAsync("Session error", ex, ct);
        }
        finally
        {
            _isAlive = false;
            if (!_handshakeCompleted && _handshakeState != null && !_handshakeState.StartsWith("Failed") && !ct.IsCancellationRequested)
            {
                await LogFailureAsync("Session terminated before handshake completion",
                    BuildIncompleteHandshakeDetail(), CancellationToken.None);
            }

            // safety net: every session must persist exactly one handshake row
            if (!_handshakeRecordPersisted)
            {
                var elapsedMs = Stopwatch.GetElapsedTime(handshakeStart).TotalMilliseconds;
                var outcome = _handshakeCompleted ? "success" : "cancelled";
                await PersistHandshakeAsync(outcome, elapsedMs, startedUtc,
                    completed: _handshakeCompleted, failureDetail: null, CancellationToken.None);
            }

            try { dtls?.Close(); } catch { }

            try
            {
                if (!_sessionEnded)
                {
                    _sessionEnded = true;
                    _onSessionEnded(_sessionKey, this);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[{SessionId}] {Remote}: Failed to remove session from registry", _sessionId, _remote);
            }
        }
    }

    private static string FormatPayloadPreview(byte[] data)
    {
        if (data.Length == 0) return "(empty)";

        try
        {
            var str = Encoding.UTF8.GetString(data);
            if (str.All(c => !char.IsControl(c) || c == '\n' || c == '\r' || c == '\t'))
            {
                return str.Length > 50 ? str[..50] + "..." : str;
            }
        }
        catch { }

        var hex = BitConverter.ToString(data.Take(24).ToArray()).Replace("-", " ");
        return data.Length > 24 ? hex + "..." : hex;
    }

    private async Task LogPacketAsync(byte[] payload, double rttMs, long readStartTicks, long readEndTicks, CancellationToken ct)
    {
        try
        {
            var remoteString = _remote.ToString();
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
                ServiceName = EchoServiceNames.Dtls,
                Protocol = TransportProtocol.Dtls,
                LocalEndpoint = $"{_options.BindAddress}:{_options.Port}",
                RemoteEndpoint = remoteString,
                PayloadLength = payload.Length,
                Payload = payload,
                ApproximateRttMs = rttMs,
                ServiceHandleNs = MonotonicTime.ElapsedNs(readStartTicks, readEndTicks),
                RecvMonotonicNs = MonotonicTime.TicksToNs(readStartTicks),
                ClientSeq = clientSeq,
                ClientSentUnixNs = clientSentUnixNs,
                RunId = runId
            };
            await _packetStore.AddAsync(record, ct);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to log packet");
        }
    }

    private async Task LogFailureAsync(string stage, Exception ex, CancellationToken ct)
    {
        try
        {
            var runId = await _runResolver.ResolveAsync(_remote.ToString(), ct);
            var failure = FailureRecordFactory.FromException(
                EchoServiceNames.Dtls, TransportProtocol.Dtls, _remote, stage, ex, runId);
            failure.Detail = BuildContextPrefix() + (failure.Detail ?? string.Empty);
            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch { }
    }

    private async Task LogFailureAsync(string stage, string detail, CancellationToken ct)
    {
        try
        {
            var runId = await _runResolver.ResolveAsync(_remote.ToString(), ct);
            var failure = FailureRecordFactory.FromMessage(
                EchoServiceNames.Dtls, TransportProtocol.Dtls, _remote, stage,
                $"{stage} for {_remote}",
                BuildContextPrefix() + detail,
                runId: runId);
            await _packetStore.AddFailureAsync(failure, ct);
        }
        catch { }
    }

    private async Task PersistHandshakeAsync(
        string outcome,
        double durationMs,
        DateTime startedUtc,
        bool completed,
        string? failureDetail,
        CancellationToken ct)
    {
        if (_handshakeRecordPersisted) return;
        _handshakeRecordPersisted = true;

        try
        {
            var remoteString = _remote.ToString();
            var runId = await _runResolver.ResolveAsync(remoteString, ct);

            int? cipherId = _selectedCipherSuite;

            var record = new HandshakeRecord
            {
                StartedUtc = startedUtc,
                CompletedUtc = completed ? startedUtc.AddMilliseconds(durationMs) : null,
                DurationMs = durationMs,
                ServiceName = EchoServiceNames.Dtls,
                Protocol = TransportProtocol.Dtls,
                RemoteEndpoint = remoteString,
                Outcome = outcome,
                ClientHelloVersion = _clientVersion,
                OfferedCipherCount = _clientCipherSuites?.Length,
                OfferedCiphersJson = HandshakeTelemetry.CiphersToJson(_clientCipherSuites),
                NegotiatedProtocol = HandshakeTelemetry.NormalizeProtocolName(_negotiatedVersion),
                NegotiatedCipherSuite = HandshakeTelemetry.NormalizeCipherSuiteName(cipherId),
                NegotiatedCipherSuiteId = cipherId,
                ServerCertType = _eccEnabled ? "ECC" : "RSA",
                LegacyCipherUsed = null,
                HelloVerifyUsed = _helloVerifyUsed,
                PostHandshakeRetransmits = _postHandshakeRetransmitCount,
                ClientHelloRetransmits = _clientHelloRetransmitCount,
                AlertLevel = _lastAlertLevel,
                AlertDescription = _lastAlertDescription,
                FailureDetail = failureDetail,
                RunId = runId
            };
            await _packetStore.AddHandshakeAsync(record, ct);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "[{SessionId}] {Remote}: Failed to persist DTLS handshake record",
                _sessionId, _remote);
        }
    }

    private string BuildContextPrefix()
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== DTLS Session Context ===");
        sb.AppendLine($"SessionId: {_sessionId}");
        sb.AppendLine($"Remote: {_remote}");
        sb.AppendLine($"Created: {_createdAt:O}");
        sb.AppendLine($"Last Activity: {_lastActivity:O}");
        sb.AppendLine($"Session Age: {(DateTime.UtcNow - _createdAt).TotalSeconds:F1}s");
        sb.AppendLine($"Handshake State: {_handshakeState ?? "Unknown"}");
        sb.AppendLine($"Client Version: {_clientVersion ?? "Unknown"}");

        if (_clientCipherSuites != null && _clientCipherSuites.Length > 0)
        {
            sb.AppendLine($"Client Cipher Suites ({_clientCipherSuites.Length}): {CipherSuiteClassifier.Describe(_clientCipherSuites)}");
            sb.AppendLine($"  Detail: {CipherSuiteClassifier.FormatAllSuites(_clientCipherSuites)}");
        }

        if (_selectedCipherSuite.HasValue)
        {
            sb.AppendLine($"Selected Cipher Suite: 0x{_selectedCipherSuite.Value:X4} ({CipherSuiteClassifier.FormatSuite(_selectedCipherSuite.Value)})");
        }

        sb.AppendLine($"Certificate Type: {(_eccEnabled ? "ECC" : "RSA")}");
        sb.AppendLine($"Alternate Cert Available: {_hasAlternateCert}");

        if (_receivedAlerts.Count > 0)
        {
            sb.AppendLine($"Alerts Received: {string.Join("; ", _receivedAlerts)}");
        }

        sb.AppendLine($"MTU: {_options.Mtu}");
        sb.AppendLine($"Certificate Subject: {_cert.Subject}");
        sb.AppendLine("=== End Context ===");
        sb.AppendLine();
        return sb.ToString();
    }

    private string BuildTimeoutDetail(double elapsedMs)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Handshake timed out after {elapsedMs:F0}ms.");
        sb.AppendLine();
        sb.AppendLine("Possible causes:");
        sb.AppendLine("  - Client did not receive server's handshake messages (MTU/fragmentation issue)");
        sb.AppendLine("  - Client rejected server certificate (verification failed)");
        sb.AppendLine("  - NAT timeout on return path");
        sb.AppendLine("  - Network packet loss");
        sb.AppendLine();
        sb.AppendLine("Diagnostic hints:");
        sb.AppendLine($"  - Server MTU is {_options.Mtu} bytes");
        if (_options.Mtu > 256)
        {
            sb.AppendLine($"    ! MTU {_options.Mtu} may be too large for NB-IoT (try 256 or lower)");
        }
        if (_clientVersion == null)
        {
            sb.AppendLine("  - Client version was never parsed (ClientHello may not have been fully processed)");
        }
        else
        {
            sb.AppendLine("  - ClientHello received OK, but client never responded to ServerHello flight");
            sb.AppendLine("    -> Likely the server packets didn't reach the client (MTU issue)");
        }
        if (_clientCipherSuites == null || _clientCipherSuites.Length == 0)
        {
            sb.AppendLine("  - Client cipher suites were never parsed");
        }
        return sb.ToString();
    }

    private string BuildIncompleteHandshakeDetail()
    {
        var sb = new StringBuilder();
        sb.AppendLine("Session was terminated before handshake completed.");
        sb.AppendLine($"Final handshake state: {_handshakeState ?? "Unknown"}");
        sb.AppendLine($"Session duration: {(DateTime.UtcNow - _createdAt).TotalSeconds:F1}s");
        sb.AppendLine();
        sb.AppendLine("This typically occurs when:");
        sb.AppendLine("  - Server was shutting down during handshake");
        sb.AppendLine("  - Client abandoned the connection");
        sb.AppendLine("  - Network connectivity was lost");
        return sb.ToString();
    }

    public void Dispose()
    {
        _isAlive = false;
        _cts.Cancel();
        _incomingQueue.Dispose();
        _cts.Dispose();
    }
}

/// <summary>
/// BouncyCastle <see cref="DatagramTransport"/> for one DTLS session. Bridges the
/// shared UDP socket and a per-session inbound queue, and reports a small MTU so
/// the DTLS layer fragments handshake messages itself (IP fragmentation is
/// unreliable over NB-IoT).
/// </summary>
internal sealed class SessionDatagramTransport : DatagramTransport
{
    // NB-IoT path MTU is often 200-512 bytes. Conservative default ensures DTLS
    // records (Certificate is ~1200 bytes for RSA-2048) fragment at the DTLS
    // layer; IP fragmentation fails over cellular.
    private const int NbIotMtu = 160;
    private const int ReceiveLimit = 4096;

    private readonly Socket _socket;
    private readonly object _socketSendLock;
    private readonly IPEndPoint _remote;
    private readonly BlockingCollection<byte[]> _incoming;
    private readonly ILogger _logger;
    private readonly CancellationToken _ct;
    private readonly int _mtu;
    private readonly int _sendDelayMs;
    private readonly int _minRetransmitWaitMs;
    private readonly Func<bool>? _handshakeCompleteProvider;

    // RFC 6347 §4.2.4: cache the last handshake flight (CCS + Finished) so it can
    // be retransmitted after handshake completion when the client never responds.
    // Constrained NB-IoT clients miss server CCS+Finished due to timing/buffer issues.
    private readonly List<byte[]> _lastFlight = new();
    private bool _lastFlightSealed;

    public IReadOnlyList<byte[]> GetLastFlight() => _lastFlight;

    public SessionDatagramTransport(Socket socket, object socketSendLock, IPEndPoint remote, BlockingCollection<byte[]> incoming, ILogger logger, CancellationToken ct, int mtu = NbIotMtu, int sendDelayMs = 0, Func<bool>? handshakeCompleteProvider = null, int minRetransmitWaitMs = 0)
    {
        _socket = socket;
        _socketSendLock = socketSendLock;
        _remote = remote;
        _incoming = incoming;
        _logger = logger;
        _ct = ct;
        _mtu = mtu <= 0 ? NbIotMtu : Math.Min(mtu, ReceiveLimit);
        _sendDelayMs = sendDelayMs < 0 ? 0 : sendDelayMs;
        _minRetransmitWaitMs = Math.Max(0, minRetransmitWaitMs);
        _handshakeCompleteProvider = handshakeCompleteProvider;

        _logger.LogDebug("{Remote}: Transport created with MTU={Mtu}", remote, _mtu);
    }

    // larger payloads reassemble at the DTLS layer
    public int GetReceiveLimit() => ReceiveLimit;

    // Max DTLS record payload (MTU minus 13-byte record header). BouncyCastle
    // uses this to fragment handshake messages.
    private const int DtlsRecordHeaderSize = 13;
    public int GetSendLimit() => Math.Max(64, _mtu - DtlsRecordHeaderSize);

    public int Receive(byte[] buf, int off, int len, int waitMillis) =>
        ReceiveInternal(new Span<byte>(buf, off, len), waitMillis);

    public int Receive(Span<byte> buffer, int waitMillis) =>
        ReceiveInternal(buffer, waitMillis);

    private int ReceiveInternal(Span<byte> destination, int waitMillis)
    {
        // Enforce a minimum wait during the handshake. BouncyCastle's 1s retransmit
        // timer fires before NB-IoT round-trips (1.5-3s+) complete; each premature
        // retransmit floods ~950 bytes into the modem's RX buffer, and the client
        // flushes stale data, often missing the server's final flight.
        var effectiveWait = waitMillis;
        if (_minRetransmitWaitMs > 0 && waitMillis > 0 && !(_handshakeCompleteProvider?.Invoke() ?? true))
        {
            effectiveWait = Math.Max(waitMillis, _minRetransmitWaitMs);
            if (effectiveWait != waitMillis)
            {
                _logger.LogDebug("{Remote}: Transport.Receive() extended wait from {Original}ms to {Effective}ms (MinRetransmitWait)",
                    _remote, waitMillis, effectiveWait);
            }
        }

        try
        {
            _logger.LogDebug("{Remote}: Transport.Receive() waiting up to {Ms}ms (queue size: {Size})",
                _remote, effectiveWait, _incoming.Count);

            if (_incoming.TryTake(out var data, effectiveWait, _ct))
            {
                var copyLen = Math.Min(destination.Length, data.Length);
                data.AsSpan(0, copyLen).CopyTo(destination);
                _logger.LogDebug("{Remote}: Transport RECV {Len} bytes from queue (remaining: {Remaining})",
                    _remote, copyLen, _incoming.Count);
                return copyLen;
            }

            if (_ct.IsCancellationRequested)
            {
                _logger.LogDebug("{Remote}: Transport.Receive() cancelled", _remote);
                throw new OperationCanceledException(_ct);
            }

            _logger.LogDebug("{Remote}: Transport.Receive() timeout after {Ms}ms (queue empty)",
                _remote, effectiveWait);
        }
        catch (ObjectDisposedException)
        {
            _logger.LogDebug("{Remote}: Transport.Receive() interrupted (queue disposed)", _remote);
        }
        catch (OperationCanceledException)
        {
            _logger.LogDebug("{Remote}: Transport.Receive() interrupted (cancelled)", _remote);
            throw;
        }

        return -1;
    }

    public void Send(byte[] buf, int off, int len)
    {
        _logger.LogDebug("{Remote}: Transport SEND {Len} bytes (MTU limit: {Mtu})", _remote, len, _mtu);

        // DTLS layer fragments to MTU; warn if an oversize record still appears
        if (len > _mtu)
        {
            _logger.LogWarning("{Remote}: Sending {Len} bytes exceeds MTU {Mtu}, record too large",
                _remote, len, _mtu);
        }

        var span = buf.AsSpan(off, len);
        LogDtlsRecordSend(span);
        CaptureLastFlight(span);

        int sent;
        lock (_socketSendLock)
        {
            sent = _socket.SendTo(buf, off, len, SocketFlags.None, _remote);
        }
        _logger.LogDebug("{Remote}: Transport sent {Sent} bytes to socket", _remote, sent);
        ApplyHandshakeSendDelay();
    }

    public void Send(ReadOnlySpan<byte> buffer)
    {
        _logger.LogDebug("{Remote}: Transport SEND {Len} bytes (span, MTU limit: {Mtu})", _remote, buffer.Length, _mtu);

        if (buffer.Length > _mtu)
        {
            _logger.LogWarning("{Remote}: Sending {Len} bytes exceeds MTU {Mtu}, record too large",
                _remote, buffer.Length, _mtu);
        }

        LogDtlsRecordSend(buffer);
        CaptureLastFlight(buffer);

        int sent;
        lock (_socketSendLock)
        {
            sent = _socket.SendTo(buffer, SocketFlags.None, _remote);
        }
        _logger.LogDebug("{Remote}: Transport sent {Sent} bytes to socket (span)", _remote, sent);
        ApplyHandshakeSendDelay();
    }

    // Captures the server's last handshake flight (CCS + Finished) for RFC 6347
    // §4.2.4 retransmission. CCS (content type 20) starts a fresh capture; the
    // first epoch-1 record (Finished) seals it.
    private void CaptureLastFlight(ReadOnlySpan<byte> data)
    {
        if (_lastFlightSealed || data.Length < 13)
            return;

        var contentType = data[0];
        var epoch = (data[3] << 8) | data[4];

        // CCS starts the last flight
        if (contentType == 20)
        {
            _lastFlight.Clear();
            _lastFlight.Add(data.ToArray());
            return;
        }

        // first epoch-1 record (Finished) seals the flight
        if (epoch >= 1 && _lastFlight.Count > 0)
        {
            _lastFlight.Add(data.ToArray());
            _lastFlightSealed = true;
            _logger.LogDebug("{Remote}: Captured last handshake flight ({Count} records, {Bytes} bytes total)",
                _remote, _lastFlight.Count, _lastFlight.Sum(r => r.Length));
        }
    }

    // Resends cached CCS+Finished on the raw socket. Called after handshake
    // completion when the client hasn't sent application data.
    public void RetransmitLastFlight()
    {
        if (_lastFlight.Count == 0)
        {
            _logger.LogDebug("{Remote}: No last flight cached for retransmit", _remote);
            return;
        }

        var totalBytes = 0;
        foreach (var record in _lastFlight)
        {
            try
            {
                lock (_socketSendLock)
                {
                    _socket.SendTo(record, SocketFlags.None, _remote);
                }
                totalBytes += record.Length;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "{Remote}: Failed to retransmit last flight record ({Len} bytes)", _remote, record.Length);
                return;
            }
        }

        _logger.LogInformation("{Remote}: Retransmitted last handshake flight ({Count} records, {Bytes} bytes)",
            _remote, _lastFlight.Count, totalBytes);
    }

    // Decodes the DTLS record header and logs content type / version / epoch /
    // seq / length plus a hex dump of the first 48 bytes.
    private void LogDtlsRecordSend(ReadOnlySpan<byte> data)
    {
        if (data.Length < 13)
        {
            _logger.LogDebug("{Remote}: SEND-HEX: Truncated record ({Len} bytes)", _remote, data.Length);
            return;
        }

        // DTLS record header: content_type(1) + version(2) + epoch(2) + sequence(6) + length(2) = 13 bytes
        var contentType = data[0];
        var version = (data[1] << 8) | data[2];
        var epoch = (data[3] << 8) | data[4];
        var seq = ((long)data[5] << 40) | ((long)data[6] << 32) | ((long)data[7] << 24) |
                  ((long)data[8] << 16) | ((long)data[9] << 8) | data[10];
        var recordLen = (data[11] << 8) | data[12];

        var contentTypeStr = contentType switch
        {
            20 => "ChangeCipherSpec",
            21 => "Alert",
            22 => "Handshake",
            23 => "ApplicationData",
            _ => $"Unknown({contentType})"
        };

        var versionStr = version switch
        {
            0xFEFF => "DTLS1.0",
            0xFEFD => "DTLS1.2",
            _ => $"0x{version:X4}"
        };

        // for handshake records, also decode the handshake header
        var hsInfo = string.Empty;
        if (contentType == 22 && data.Length >= 25) // 13 record + 12 handshake
        {
            var hsType = data[13];
            var hsLen = (data[14] << 16) | (data[15] << 8) | data[16];
            var msgSeq = (data[17] << 8) | data[18];
            var fragOff = (data[19] << 16) | (data[20] << 8) | data[21];
            var fragLen = (data[22] << 16) | (data[23] << 8) | data[24];

            var hsTypeStr = hsType switch
            {
                0 => "HelloRequest",
                1 => "ClientHello",
                2 => "ServerHello",
                3 => "HelloVerifyRequest",
                11 => "Certificate",
                12 => "ServerKeyExchange",
                13 => "CertificateRequest",
                14 => "ServerHelloDone",
                15 => "CertificateVerify",
                16 => "ClientKeyExchange",
                20 => "Finished",
                _ => $"Type{hsType}"
            };

            hsInfo = $", hs={hsTypeStr}, msgSeq={msgSeq}, fragOff={fragOff}, fragLen={fragLen}, totalLen={hsLen}";
        }

        _logger.LogDebug("{Remote}: SEND-RECORD: {ContentType}, {Version}, epoch={Epoch}, seq={Seq}, len={Len}{HsInfo}",
            _remote, contentTypeStr, versionStr, epoch, seq, recordLen, hsInfo);

        // hex dump of first 48 bytes (record header + start of payload)
        var hexBytes = Math.Min(48, data.Length);
        var hex = BitConverter.ToString(data.Slice(0, hexBytes).ToArray()).Replace("-", " ");
        var ellipsis = data.Length > 48 ? "..." : string.Empty;
        _logger.LogDebug("{Remote}: SEND-HEX: {Hex}{Ellipsis}", _remote, hex, ellipsis);
    }

    public void Close() { }

    private void ApplyHandshakeSendDelay()
    {
        if (_sendDelayMs <= 0)
            return;

        if (_handshakeCompleteProvider != null && _handshakeCompleteProvider())
            return;

        try { Thread.Sleep(_sendDelayMs); } catch { }
    }
}

/// <summary>
/// BouncyCastle <see cref="DefaultTlsServer"/> specialization for DTLS echo.
/// Advertises a broad cipher-suite range for IoT compatibility, supports both RSA
/// and ECC (ECDSA) certificates (ST87M01), and reports handshake state back to the
/// parent session for failure diagnostics.
/// </summary>
internal sealed class SessionTlsServer : DefaultTlsServer
{
    private readonly X509Certificate2 _cert;
    private readonly BcTlsCrypto _crypto;
    private readonly ILogger _logger;
    private readonly DtlsClientSession? _session;
    private readonly bool _useEcc;

    public SecurityParameters? NegotiatedParameters { get; private set; }

    public SessionTlsServer(BcTlsCrypto crypto, X509Certificate2 cert, ILogger logger, DtlsClientSession? session = null, bool useEcc = false) : base(crypto)
    {
        _crypto = crypto;
        _cert = cert;
        _logger = logger;
        _session = session;
        _useEcc = useEcc;

        _logger.LogDebug("SessionTlsServer created with {KeyType} certificate", useEcc ? "ECC" : "RSA");
    }

    // DTLS 1.0 and 1.2
    protected override ProtocolVersion[] GetSupportedVersions() =>
        new[] { ProtocolVersion.DTLSv12, ProtocolVersion.DTLSv10 };

    protected override int[] GetSupportedCipherSuites()
    {
        if (_useEcc)
        {
            // ECDSA suites for ST87M01 and other ECC-only clients
            return new[]
            {
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,  // 0xC02B
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,  // 0xC02C
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,  // 0xC023
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,  // 0xC024
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,     // 0xC009
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,     // 0xC00A
            };
        }

        // RSA suites for legacy clients
        return new[]
        {
            // ECDHE-RSA: forward secrecy, preferred
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,  // 0xC02F
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,  // 0xC030
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,  // 0xC027
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,  // 0xC028
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,     // 0xC013
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,     // 0xC014

            // Static-RSA (no forward secrecy); some NB-IoT modems need these
            CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,        // 0x009C
            CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,        // 0x009D
            CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256,        // 0x003C
            CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,        // 0x003D
            CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,           // 0x002F
            CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,           // 0x0035
            CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA,          // 0x000A
        };
    }

    protected override TlsCredentialedSigner GetECDsaSignerCredentials()
    {
        _logger.LogDebug("GetECDsaSignerCredentials called");
        var chain = BuildCertChain();
        var keyPair = GetEcdsaKeyPair();
        return new BcDefaultTlsCredentialedSigner(
            new TlsCryptoParameters(m_context),
            _crypto,
            keyPair.Private,
            chain,
            new SignatureAndHashAlgorithm(Org.BouncyCastle.Tls.HashAlgorithm.sha256, SignatureAlgorithm.ecdsa));
    }

    protected override TlsCredentialedSigner GetRsaSignerCredentials()
    {
        _logger.LogDebug("GetRsaSignerCredentials called");
        var chain = BuildCertChain();
        var keyPair = GetRsaKeyPair();
        return new BcDefaultTlsCredentialedSigner(
            new TlsCryptoParameters(m_context),
            _crypto,
            keyPair.Private,
            chain,
            new SignatureAndHashAlgorithm(Org.BouncyCastle.Tls.HashAlgorithm.sha256, SignatureAlgorithm.rsa));
    }

    protected override TlsCredentialedDecryptor GetRsaEncryptionCredentials()
    {
        _logger.LogDebug("GetRsaEncryptionCredentials called");
        var chain = BuildCertChain();
        var keyPair = GetRsaKeyPair();
        return new BcDefaultTlsCredentialedDecryptor(_crypto, chain, keyPair.Private);
    }

    public override void NotifyClientVersion(ProtocolVersion version)
    {
        _logger.LogDebug("Client version: {Version}", version);
        _session?.SetClientVersion(version.ToString());
        base.NotifyClientVersion(version);
    }

    public override void NotifyOfferedCipherSuites(int[] suites)
    {
        var desc = CipherSuiteClassifier.Describe(suites);
        _logger.LogInformation("Client offers {Count} cipher suites: {Desc}", suites.Length, desc);
        _logger.LogDebug("Client cipher suites: {All}", CipherSuiteClassifier.FormatAllSuites(suites));

        _session?.SetClientCipherSuites(suites);

        var supported = GetSupportedCipherSuites();
        var common = suites.Intersect(supported).ToArray();
        _logger.LogInformation("{CommonCount} compatible suites: {Suites}",
            common.Length, string.Join(", ", common.Select(s => $"0x{s:X4}({CipherSuiteClassifier.FormatSuite(s)})")));

        if (common.Length == 0)
        {
            _logger.LogError(
                "No compatible cipher suites; handshake will fail. " +
                "Server offers {ServerMode} suites but client has none in common (likely a cert-type/cipher mismatch).",
                _useEcc ? "ECDSA" : "RSA");
        }

        base.NotifyOfferedCipherSuites(suites);
    }

    public override void NotifySecureRenegotiation(bool secure)
    {
        _logger.LogDebug("Secure renegotiation: {Secure}", secure);
        base.NotifySecureRenegotiation(secure);
    }

    public override void NotifyAlertRaised(short level, short desc, string msg, Exception cause)
    {
        var levelStr = level == AlertLevel.warning ? "warning" : "fatal";
        _logger.LogWarning("Alert raised: level={Level}, desc={Desc}, msg={Msg}",
            levelStr, desc, msg ?? "(none)");
        if (cause != null) _logger.LogWarning(cause, "Alert cause");
        base.NotifyAlertRaised(level, desc, msg, cause);
    }

    public override void NotifyAlertReceived(short level, short desc)
    {
        var levelStr = level == AlertLevel.warning ? "warning" : "fatal";
        _logger.LogWarning("Alert received from client: level={Level}, desc={Desc} ({DescName})",
            levelStr, desc, GetAlertName(desc));
        _session?.AddReceivedAlert(level, desc);
        base.NotifyAlertReceived(level, desc);
    }

    private static string GetAlertName(short desc) => desc switch
    {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed",
        22 => "record_overflow",
        30 => "decompression_failure",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        90 => "user_canceled",
        100 => "no_renegotiation",
        110 => "unsupported_extension",
        _ => $"unknown({desc})"
    };

    public override void NotifyHandshakeComplete()
    {
        NegotiatedParameters = m_context.SecurityParameters;
        _logger.LogDebug("Handshake complete");
        base.NotifyHandshakeComplete();
    }

    private Certificate BuildCertChain()
    {
        var bcCert = DotNetUtilities.FromX509Certificate(_cert);
        var tlsCert = _crypto.CreateCertificate(bcCert.GetEncoded());
        return new Certificate(new[] { tlsCert });
    }

    private AsymmetricCipherKeyPair GetRsaKeyPair()
    {
        var rsa = _cert.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("Certificate has no RSA private key");
        return DotNetUtilities.GetRsaKeyPair(rsa.ExportParameters(true));
    }

    private AsymmetricCipherKeyPair GetEcdsaKeyPair()
    {
        var ecdsa = _cert.GetECDsaPrivateKey()
            ?? throw new InvalidOperationException("Certificate has no ECDSA private key");
        var parameters = ecdsa.ExportParameters(true);
        return DotNetUtilities.GetECKeyPair("ECDSA", parameters);
    }
}
