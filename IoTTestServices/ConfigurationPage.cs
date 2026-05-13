using System.Net;
using System.Text.Json;
using IoTTestServices.Core.Dashboard;
using IoTTestServices.Echo.Dtls;
using IoTTestServices.Echo.Tcp;
using IoTTestServices.Echo.Tls;
using IoTTestServices.Echo.Udp;
using IoTTestServices.Mirror.Http;
using IoTTestServices.Mirror.Https;
using IoTTestServices.Services;

namespace IoTTestServices;

/// <summary>HTML for <c>GET /config</c> plus the embedded <c>appsettings.json</c> snippet.</summary>
internal static class ConfigurationPage
{
    public static string Render(
        OpenVpnOptions vpn,
        UdpEchoOptions udp,
        TcpEchoOptions tcp,
        TlsEchoOptions tls,
        DtlsEchoOptions dtls,
        HttpMirrorOptions http,
        HttpsMirrorOptions https,
        string caName,
        string? rsaCaPath,
        string? eccCaPath)
    {
        var json = JsonSerializer.Serialize(
            BuildSnapshot(vpn, udp, tcp, tls, dtls, http, https, caName, rsaCaPath, eccCaPath),
            new JsonSerializerOptions { WriteIndented = true });

        var (rsaCaStatus, rsaCaPem) = ReadCaPem(rsaCaPath);
        var (eccCaStatus, eccCaPem) = ReadCaPem(eccCaPath);

        return $@"<!doctype html>
<html>
<head>
  <meta charset=""utf-8"" />
  <title>IoT Test Services Configuration</title>
  <style>
    body {{ font-family: sans-serif; margin: 1rem; }}
    h2 {{ margin-top: 0; }}
    table {{ border-collapse: collapse; margin-bottom: 1rem; }}
    th, td {{ border: 1px solid #ccc; padding: 4px 6px; font-size: 0.9rem; }}
    th {{ background: #f5f5f5; text-align:left; }}
    pre {{ background:#f5f5f5; padding:8px; overflow-x:auto; max-height:200px; }}
    a {{ text-decoration:none; color:#0645ad; }}
  </style>
</head>
<body>
  <h2>IoT Test Services - Configuration</h2>
  <p><a href=""/"">Back to overview</a></p>

  <h3>Effective per-service settings</h3>
  <table>
    <tr><th>Service</th><th>Enabled</th><th>Bind address</th><th>Port</th><th>PreferEcc</th><th>Legacy ciphers</th></tr>
    <tr><td>UDP</td><td>{udp.Enabled}</td><td>{udp.BindAddress}</td><td>{udp.Port}</td><td>-</td><td>-</td></tr>
    <tr><td>TCP</td><td>{tcp.Enabled}</td><td>{tcp.BindAddress}</td><td>{tcp.Port}</td><td>-</td><td>-</td></tr>
    <tr><td>TLS</td><td>{tls.Enabled}</td><td>{tls.BindAddress}</td><td>{tls.Port}</td><td>{tls.PreferEcc}</td><td>{tls.EnableLegacyCiphers}</td></tr>
    <tr><td>DTLS</td><td>{dtls.Enabled}</td><td>{dtls.BindAddress}</td><td>{dtls.Port}</td><td>{dtls.PreferEcc}</td><td>-</td></tr>
    <tr><td>HTTP</td><td>{http.Enabled}</td><td>{http.BindAddress}</td><td>{http.Port}</td><td>-</td><td>-</td></tr>
    <tr><td>HTTPS</td><td>{https.Enabled}</td><td>{https.BindAddress}</td><td>{https.Port}</td><td>{https.PreferEcc}</td><td>{https.EnableLegacyCiphers}</td></tr>
  </table>

  <h3>Configuration snippet (appsettings.json)</h3>
  <p>Update your <code>EchoServices</code> section with this snippet and restart the container to apply changes.</p>
  <pre>{HtmlEncoder.Escape(json)}</pre>

  <h3>Certificate Authorities</h3>
  <p>Name: {HtmlEncoder.Escape(caName)}</p>

  <h4>RSA CA</h4>
  <p>Status: {rsaCaStatus}. <a href=""/certificates/authority/rsa"">Download PEM</a></p>
  {(string.IsNullOrEmpty(rsaCaPem) ? "<p>RSA CA file is not present on disk.</p>" : $"<pre>{rsaCaPem}</pre>")}

  <h4>ECC CA (ST87M01 compatible)</h4>
  <p>Status: {eccCaStatus}. <a href=""/certificates/authority/ecc"">Download PEM</a></p>
  {(string.IsNullOrEmpty(eccCaPem) ? "<p>ECC CA file is not present on disk.</p>" : $"<pre>{eccCaPem}</pre>")}
</body>
</html>";
    }

    // shape mirrors the appsettings.json section
    private static object BuildSnapshot(
        OpenVpnOptions vpn,
        UdpEchoOptions udp,
        TcpEchoOptions tcp,
        TlsEchoOptions tls,
        DtlsEchoOptions dtls,
        HttpMirrorOptions http,
        HttpsMirrorOptions https,
        string caName,
        string? rsaCaPath,
        string? eccCaPath) => new
        {
            OpenVpn = new
            {
                vpn.InterfaceName,
                vpn.ConnectionAttempts,
                vpn.ConnectionAttemptDelaySeconds,
                vpn.InitialDelaySeconds,
                vpn.ConfigPath,
                vpn.LogPath,
                vpn.StopOnConnectionFailure,
                vpn.DumpLogOnFailure
            },
            EchoServices = new
            {
                Udp = new { udp.Port, udp.BindAddress, udp.Enabled },
                Tcp = new { tcp.Port, tcp.BindAddress, tcp.Enabled },
                Tls = new
                {
                    tls.Port,
                    tls.BindAddress,
                    tls.Enabled,
                    tls.RsaCertPath,
                    tls.RsaCertPassword,
                    tls.EccCertPath,
                    tls.EccCertPassword,
                    tls.PreferEcc,
                    tls.EnableLegacyCiphers
                },
                Dtls = new
                {
                    dtls.Port,
                    dtls.BindAddress,
                    dtls.Enabled,
                    dtls.RsaCertPath,
                    dtls.RsaCertPassword,
                    dtls.EccCertPath,
                    dtls.EccCertPassword,
                    dtls.PreferEcc
                },
                Http = new { http.Port, http.BindAddress, http.Enabled },
                Https = new
                {
                    https.Port,
                    https.BindAddress,
                    https.Enabled,
                    https.RsaCertPath,
                    https.RsaCertPassword,
                    https.EccCertPath,
                    https.EccCertPassword,
                    https.PreferEcc,
                    https.EnableLegacyCiphers
                }
            },
            Certificates = new
            {
                Authority = new
                {
                    Name = caName,
                    RsaPublicCertPath = rsaCaPath,
                    EccPublicCertPath = eccCaPath
                }
            }
        };

    private static (string Status, string Pem) ReadCaPem(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return ("Not found", string.Empty);

        return ("Available", WebUtility.HtmlEncode(File.ReadAllText(path)));
    }
}
