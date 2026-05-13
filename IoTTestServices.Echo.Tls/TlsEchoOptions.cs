namespace IoTTestServices.Echo.Tls;

/// <summary>TLS echo settings. Bound to <c>EchoServices:Tls</c>.</summary>
public sealed class TlsEchoOptions
{
    public bool Enabled { get; set; } = true;
    public int Port { get; set; } = 5003;
    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>RSA certificate (PFX) for ECDHE_RSA and static-RSA clients.</summary>
    public string RsaCertPath { get; set; } = "/app/certs/tls/server.pfx";
    public string? RsaCertPassword { get; set; }

    /// <summary>
    /// ECC (ECDSA) certificate (PFX) for ECDHE_ECDSA clients (ST87M01). When set,
    /// the server picks between RSA and ECC by inspecting the ClientHello.
    /// </summary>
    public string? EccCertPath { get; set; } = "/app/certs/tls/server-ecc.pfx";
    public string? EccCertPassword { get; set; }

    /// <summary>Prefer the ECC cert when both are available and the client supports both.</summary>
    public bool PreferEcc { get; set; } = true;

    /// <summary>
    /// Enable static-RSA cipher suites (TLS_RSA_WITH_AES_*) for devices without
    /// ECDHE support (BC660K-GL). No forward secrecy; needs OpenSSL SECLEVEL &lt;= 1.
    /// </summary>
    public bool EnableLegacyCiphers { get; set; } = true;
}
