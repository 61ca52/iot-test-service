namespace IoTTestServices.Echo.Dtls;

/// <summary>
/// DTLS echo settings. Bound to <c>EchoServices:Dtls</c>. Defaults tuned for NB-IoT.
/// </summary>
public sealed class DtlsEchoOptions
{
    public bool Enabled { get; set; } = true;
    public int Port { get; set; } = 5004;
    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>RSA certificate (PFX) for legacy and ECDHE_RSA clients.</summary>
    public string RsaCertPath { get; set; } = "/app/certs/dtls/server.pfx";
    public string? RsaCertPassword { get; set; }

    /// <summary>
    /// ECC certificate (PFX) for ECDSA clients (ST87M01). When set, the server
    /// picks between RSA and ECC by inspecting the ClientHello.
    /// </summary>
    public string? EccCertPath { get; set; } = "/app/certs/dtls/server-ecc.pfx";
    public string? EccCertPassword { get; set; }

    /// <summary>Prefer the ECC cert when both are available and the client supports both.</summary>
    public bool PreferEcc { get; set; } = true;

    /// <summary>
    /// Max DTLS record size. 256 by default to fit constrained modem RX buffers
    /// (typically 256-512 bytes, e.g. fwDTLS offload paths).
    /// </summary>
    public int Mtu { get; set; } = 256;

    /// <summary>Enable DTLS HelloVerifyRequest cookie exchange to filter spoofed datagrams.</summary>
    public bool EnableHelloVerifyRequest { get; set; } = false;

    /// <summary>Minutes between rotations of the stateless-cookie secret.</summary>
    public int CookieSecretRotationMinutes { get; set; } = 10;

    /// <summary>Inter-record delay (ms) inserted during the server's handshake flight.</summary>
    public int HandshakeSendDelayMs { get; set; } = 0;

    /// <summary>Run an OpenSSL DTLS self-test against the server shortly after startup.</summary>
    public bool EnableSelfTest { get; set; } = true;

    /// <summary>Path to the DTLS self-test script. Empty disables the self-test.</summary>
    public string SelfTestScript { get; set; } = "/app/scripts/dtls-selftest.sh";

    /// <summary>
    /// Minimum wait (ms) before the transport reports a handshake timeout.
    /// BouncyCastle's 1s default fires before NB-IoT round-trips (1.5-3s+) finish;
    /// each premature retransmit floods ~950 bytes into a constrained modem's RX
    /// buffer. Zero uses BouncyCastle defaults.
    /// </summary>
    public int MinRetransmitWaitMs { get; set; } = 5_000;

    /// <summary>
    /// Retransmits of the server's last handshake flight (CCS + Finished) after
    /// handshake completion when no application data arrives. RFC 6347 §4.2.4
    /// requires the server be ready to retransmit; constrained NB-IoT clients
    /// (BC660K-GL) often need the extra chances. Zero disables.
    /// </summary>
    public int PostHandshakeRetransmitCount { get; set; } = 3;

    /// <summary>
    /// Interval (ms) between post-handshake CCS+Finished retransmissions. Should
    /// be at least 2x expected cellular one-way latency (~800 ms on NB-IoT).
    /// </summary>
    public int PostHandshakeRetransmitIntervalMs { get; set; } = 3_000;
}
