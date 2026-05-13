namespace IoTTestServices.Mirror.Https;

/// <summary>HTTPS mirror settings. Bound to <c>EchoServices:Https</c>.</summary>
public sealed class HttpsMirrorOptions
{
    public bool Enabled { get; set; } = true;
    public int Port { get; set; } = 443;
    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>RSA certificate (PFX) for ECDHE_RSA and static-RSA clients.</summary>
    public string RsaCertPath { get; set; } = "/app/certs/https/server.pfx";
    public string? RsaCertPassword { get; set; }

    /// <summary>
    /// ECC (ECDSA) certificate (PFX) for ECDHE_ECDSA clients (ST87M01). When set,
    /// the server picks between RSA and ECC by inspecting the ClientHello.
    /// </summary>
    public string? EccCertPath { get; set; } = "/app/certs/https/server-ecc.pfx";
    public string? EccCertPassword { get; set; }

    /// <summary>Prefer the ECC cert when both are available and the client supports both.</summary>
    public bool PreferEcc { get; set; } = true;

    /// <summary>
    /// Enable static-RSA cipher suites (TLS_RSA_WITH_AES_*) for devices without
    /// ECDHE support (BC660K-GL). No forward secrecy; needs OpenSSL SECLEVEL &lt;= 1.
    /// </summary>
    public bool EnableLegacyCiphers { get; set; } = true;
}
