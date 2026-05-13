using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using IoTTestServices.Core.Packets;
using IoTTestServices.Echo.Dtls;
using IoTTestServices.Echo.Tls;
using IoTTestServices.Mirror.Https;
using IoTTestServices.Services;
using Microsoft.Extensions.Options;

namespace IoTTestServices.Runs;

/// <summary>
/// Builds a <see cref="RunEnvironmentRecord"/> from live server state when a run is
/// created. Captures hostname, OS, .NET runtime, server build, cert fingerprints
/// (from configured PFX/PEM paths), and VPN tunnel state. Non-portable extras land
/// in <see cref="RunEnvironmentRecord.ExtrasJson"/>.
/// </summary>
public interface IRunEnvironmentCapturer
{
    RunEnvironmentRecord Capture(long runId);
}

internal sealed class RunEnvironmentCapturer : IRunEnvironmentCapturer
{
    private readonly OpenVpnStatus _vpnStatus;
    private readonly IOptions<OpenVpnOptions> _vpnOptions;
    private readonly IOptions<TlsEchoOptions> _tlsOptions;
    private readonly IOptions<DtlsEchoOptions> _dtlsOptions;
    private readonly IOptions<HttpsMirrorOptions> _httpsOptions;
    private readonly string? _caRsaPath;
    private readonly string? _caEccPath;

    public RunEnvironmentCapturer(
        OpenVpnStatus vpnStatus,
        IOptions<OpenVpnOptions> vpnOptions,
        IOptions<TlsEchoOptions> tlsOptions,
        IOptions<DtlsEchoOptions> dtlsOptions,
        IOptions<HttpsMirrorOptions> httpsOptions,
        IConfiguration configuration)
    {
        _vpnStatus = vpnStatus;
        _vpnOptions = vpnOptions;
        _tlsOptions = tlsOptions;
        _dtlsOptions = dtlsOptions;
        _httpsOptions = httpsOptions;
        _caRsaPath = configuration.GetValue<string>("Certificates:Authority:RsaPublicCertPath");
        _caEccPath = configuration.GetValue<string>("Certificates:Authority:EccPublicCertPath");
    }

    public RunEnvironmentRecord Capture(long runId)
    {
        var assembly = typeof(RunEnvironmentCapturer).Assembly;

        return new RunEnvironmentRecord
        {
            RunId = runId,
            CapturedUtc = DateTime.UtcNow,
            Hostname = SafeGet(() => Environment.MachineName),
            Os = RuntimeInformation.OSDescription,
            DotnetVersion = RuntimeInformation.FrameworkDescription,
            ServerBuild = ReadAssemblyMetadata(assembly, "BuildDate"),
            ServerAssemblyVersion = assembly.GetName().Version?.ToString(),
            SchemaVersion = Program.CurrentSchemaVersion.ToString(),
            RsaCertFingerprint = TryFingerprintPfx(_tlsOptions.Value.RsaCertPath, _tlsOptions.Value.RsaCertPassword)
                                 ?? TryFingerprintPfx(_dtlsOptions.Value.RsaCertPath, _dtlsOptions.Value.RsaCertPassword)
                                 ?? TryFingerprintPfx(_httpsOptions.Value.RsaCertPath, _httpsOptions.Value.RsaCertPassword),
            EccCertFingerprint = TryFingerprintPfx(_tlsOptions.Value.EccCertPath, _tlsOptions.Value.EccCertPassword)
                                 ?? TryFingerprintPfx(_dtlsOptions.Value.EccCertPath, _dtlsOptions.Value.EccCertPassword)
                                 ?? TryFingerprintPfx(_httpsOptions.Value.EccCertPath, _httpsOptions.Value.EccCertPassword),
            CaRsaFingerprint = TryFingerprintPem(_caRsaPath),
            CaEccFingerprint = TryFingerprintPem(_caEccPath),
            VpnInterface = _vpnOptions.Value.InterfaceName,
            VpnIpv4 = _vpnStatus.VpnIp,
            VpnConnected = _vpnStatus.Connected,
            ExtrasJson = BuildExtrasJson()
        };
    }

    private string? BuildExtrasJson()
    {
        // best-effort portable extras: per-interface MTU when discoverable
        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .Select(n => new
                {
                    name = n.Name,
                    mtu = SafeMtu(n),
                    ipv4 = n.GetIPProperties().UnicastAddresses
                        .FirstOrDefault(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?
                        .Address.ToString()
                })
                .ToArray();

            return System.Text.Json.JsonSerializer.Serialize(new { interfaces });
        }
        catch
        {
            return null;
        }
    }

    private static int? SafeMtu(NetworkInterface n)
    {
        try { return n.GetIPProperties().GetIPv4Properties()?.Mtu; }
        catch { return null; }
    }

    private static string? ReadAssemblyMetadata(Assembly assembly, string key) =>
        assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
                .FirstOrDefault(a => a.Key == key)?.Value;

    // SHA-256 fingerprint (lowercase hex, no separators) of the PFX's public
    // certificate. Null when the file is missing or unreadable. Never hashes
    // the private key.
    private static string? TryFingerprintPfx(string? path, string? password)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        try
        {
            using var cert = X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.EphemeralKeySet);
            return Convert.ToHexString(SHA256.HashData(cert.RawData)).ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    private static string? TryFingerprintPem(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        try
        {
            using var cert = X509Certificate2.CreateFromPemFile(path);
            return Convert.ToHexString(SHA256.HashData(cert.RawData)).ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    private static T? SafeGet<T>(Func<T> get) where T : class
    {
        try { return get(); } catch { return null; }
    }
}
