using System.Net;
using System.Text;

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

var parseResult = ProvisionerSettings.TryParse(args, out var settings, out var error);
if (!parseResult)
{
    if (!string.IsNullOrWhiteSpace(error))
    {
        Console.Error.WriteLine(error);
    }

    ProvisionerSettings.PrintUsage();
    return 1;
}

if (settings!.ShowHelp)
{
    ProvisionerSettings.PrintUsage();
    return 0;
}

var provisioner = new CertificateProvisioner(settings);
try
{
    await provisioner.RunAsync();
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Certificate provisioning failed: {ex.Message}");
    Console.Error.WriteLine(ex);
    return 2;
}

internal sealed record ProvisionerSettings(string OutputDirectory, bool Force, bool ShowHelp)
{
    public static bool TryParse(IReadOnlyList<string> args, out ProvisionerSettings? settings, out string? error)
    {
        settings = null;
        error = null;

        var output = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "DockerSetup", "certs"));
        var force = false;
        var showHelp = false;

        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "-o":
                case "--output":
                    if (i + 1 >= args.Count)
                    {
                        error = "Missing value for --output.";
                        return false;
                    }

                    output = Path.GetFullPath(args[++i]);
                    break;
                case "-f":
                case "--force":
                    force = true;
                    break;
                case "-h":
                case "--help":
                case "/?":
                    showHelp = true;
                    break;
                default:
                    error = $"Unknown argument: {arg}";
                    return false;
            }
        }

        settings = new ProvisionerSettings(output, force, showHelp);
        return true;
    }

    public static void PrintUsage()
    {
        Console.WriteLine("""
Usage: dotnet run --project Tools/CertificateProvisioner -- [options]

Options:
  -o|--output <path>   Target directory for generated certs (default: DockerSetup/certs)
  -f|--force           Recreate certificates even if they already exist
  -h|--help            Show this help

Output Structure:
  authority/
    ca.pfx, ca.crt           (RSA CA)
    ca-ecc.pfx, ca-ecc.crt   (ECC CA for ST87M01 compatibility)
  tls/, dtls/, https/
    server.pfx, server.crt, server.key       (RSA certificates)
    server-ecc.pfx, server-ecc.crt, server-ecc.key (ECC certificates)
""");
    }
}

internal enum KeyType
{
    Rsa,
    Ecc
}

internal sealed class CertificateProvisioner
{
    private readonly ProvisionerSettings _settings;
    private readonly AuthorityPaths _rsaAuthorityPaths;
    private readonly AuthorityPaths _eccAuthorityPaths;
    private readonly IReadOnlyList<ServiceCertificatePlan> _servicePlans;

    public CertificateProvisioner(ProvisionerSettings settings)
    {
        _settings = settings;
        _rsaAuthorityPaths = AuthorityPaths.FromRoot(settings.OutputDirectory, KeyType.Rsa);
        _eccAuthorityPaths = AuthorityPaths.FromRoot(settings.OutputDirectory, KeyType.Ecc);

        // VPN IP addresses common in IoT test setups; added to SAN so Mbed TLS
        // can verify when connecting via VPN.
        var commonVpnIps = new[]
        {
            IPAddress.IPv6Loopback,          // ::1
            IPAddress.Loopback,              // 127.0.0.1
            IPAddress.Parse("10.64.0.1"),    // OpenVPN default gateway
            IPAddress.Parse("10.64.0.2"),    // Common VPN client IP
            IPAddress.Parse("10.64.0.3"),
            IPAddress.Parse("10.64.0.4"),
            IPAddress.Parse("10.64.0.5"),
            IPAddress.Parse("10.2.0.1"),     // Alternative VPN range
            IPAddress.Parse("10.2.1.120"),   // Specific deployment IP
            IPAddress.Parse("10.8.0.1"),     // Another common OpenVPN range
            IPAddress.Parse("10.8.0.2"),
        };

        _servicePlans =
        [
            new ServiceCertificatePlan(
                Key: "tls",
                FriendlyName: "TLS Echo Service",
                Subject: "CN=IoT Test Services TLS",
                DnsNames: ["iot-tls.test", "iot-test-services", "localhost"],
                IpAddresses: commonVpnIps),
            new ServiceCertificatePlan(
                Key: "dtls",
                FriendlyName: "DTLS Echo Service",
                Subject: "CN=IoT Test Services DTLS",
                DnsNames: ["iot-dtls.test", "iot-test-services", "localhost"],
                IpAddresses: commonVpnIps),
            new ServiceCertificatePlan(
                Key: "https",
                FriendlyName: "HTTPS Mirror Service",
                Subject: "CN=IoT Test Services HTTPS",
                DnsNames: ["iot-https.test", "iot-test-services", "localhost"],
                IpAddresses: commonVpnIps)
        ];
    }

    public async Task RunAsync()
    {
        Directory.CreateDirectory(_settings.OutputDirectory);
        Console.WriteLine($"Ensuring certificate assets under {_settings.OutputDirectory}");
        Console.WriteLine();

        Console.WriteLine("=== RSA Certificates (Legacy/Broad Compatibility) ===");
        using var rsaAuthority = EnsureAuthority(KeyType.Rsa, _rsaAuthorityPaths);
        foreach (var plan in _servicePlans)
        {
            EnsureServiceCertificate(plan, rsaAuthority, KeyType.Rsa);
        }

        Console.WriteLine();

        // ECC CA + service certs for ST87M01 and other ECDSA-only clients
        Console.WriteLine("=== ECC Certificates (ST87M01 / ECDSA-Only Clients) ===");
        using var eccAuthority = EnsureAuthority(KeyType.Ecc, _eccAuthorityPaths);
        foreach (var plan in _servicePlans)
        {
            EnsureServiceCertificate(plan, eccAuthority, KeyType.Ecc);
        }

        Console.WriteLine();
        Console.WriteLine("Certificate provisioning complete.");

        await Task.CompletedTask;
    }

    private X509Certificate2 EnsureAuthority(KeyType keyType, AuthorityPaths paths)
    {
        Directory.CreateDirectory(paths.Directory);

        if (!_settings.Force && File.Exists(paths.PfxPath))
        {
            var existing = LoadCertificate(paths.PfxPath);
            Console.WriteLine($"OK | Reusing {keyType} CA: {paths.PfxPath}");
            EnsureAuthorityPublicPem(existing, paths);
            return existing;
        }

        Console.WriteLine($"X- | Creating {keyType} certificate authority...");

        X509Certificate2 certificateWithKey;

        if (keyType == KeyType.Ecc)
        {
            // NIST P-256 (prime256v1); required for ST87M01 compatibility
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest(
                $"CN=IoT Test Services Test CA (ECC)",
                ecdsa,
                HashAlgorithmName.SHA256);

            AddCaExtensions(request);

            var cert = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(5));

            certificateWithKey = EnsurePrivateKeyEcc(cert, ecdsa);
        }
        else
        {
            // RSA CA for legacy clients
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest(
                "CN=IoT Test Services Test CA",
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);

            AddCaExtensions(request);

            var cert = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(5));

            certificateWithKey = EnsurePrivateKeyRsa(cert, rsa);
        }

        using (certificateWithKey)
        {
            WritePfx(paths.PfxPath, certificateWithKey);
            WritePem(paths.PublicCertPath, "CERTIFICATE", certificateWithKey.Export(X509ContentType.Cert));
            Console.WriteLine($"OK | Created {keyType} CA certificate at {paths.PublicCertPath}");
        }

        return LoadCertificate(paths.PfxPath);
    }

    private static void AddCaExtensions(CertificateRequest request)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true));
    }

    private void EnsureAuthorityPublicPem(X509Certificate2 authority, AuthorityPaths paths)
    {
        if (!_settings.Force && File.Exists(paths.PublicCertPath))
        {
            return;
        }

        WritePem(paths.PublicCertPath, "CERTIFICATE", authority.Export(X509ContentType.Cert));
        Console.WriteLine($"OK | Refreshed CA public certificate at {paths.PublicCertPath}");
    }

    private void EnsureServiceCertificate(ServiceCertificatePlan plan, X509Certificate2 authority, KeyType keyType)
    {
        var paths = plan.ResolvePaths(_settings.OutputDirectory, keyType);
        Directory.CreateDirectory(paths.Directory);
        var needsCreation = _settings.Force || paths.IsMissingAny();

        if (!needsCreation)
        {
            Console.WriteLine($"OK | {plan.FriendlyName} ({keyType}) certificate already present ({paths.PfxPath})");
            return;
        }

        Console.WriteLine($"X- | Issuing {keyType} certificate for {plan.FriendlyName}...");

        using var serialSource = RandomNumberGenerator.Create();
        var serial = new byte[16];
        serialSource.GetBytes(serial);

        X509Certificate2 certificateWithKey;
        byte[] privateKeyBytes;

        if (keyType == KeyType.Ecc)
        {
            // NIST P-256 (prime256v1)
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest(
                plan.Subject + " (ECC)",
                ecdsa,
                HashAlgorithmName.SHA256);

            AddServiceExtensions(request, plan, keyType);

            var cert = request.Create(
                authority,
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(2),
                serial);

            certificateWithKey = EnsurePrivateKeyEcc(cert, ecdsa);
            privateKeyBytes = ecdsa.ExportPkcs8PrivateKey();
        }
        else
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest(
                plan.Subject,
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);

            AddServiceExtensions(request, plan, keyType);

            var cert = request.Create(
                authority,
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(2),
                serial);

            certificateWithKey = EnsurePrivateKeyRsa(cert, rsa);
            privateKeyBytes = rsa.ExportPkcs8PrivateKey();
        }

        using (certificateWithKey)
        {
            WritePfx(paths.PfxPath, certificateWithKey);
            WritePem(paths.CertificatePemPath, "CERTIFICATE", certificateWithKey.Export(X509ContentType.Cert));
            WritePem(paths.PrivateKeyPath, "PRIVATE KEY", privateKeyBytes);

            Console.WriteLine($"OK | Issued new {keyType} certificate for {plan.FriendlyName}");
        }
    }

    private static void AddServiceExtensions(CertificateRequest request, ServiceCertificatePlan plan, KeyType keyType)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));

        // KeyUsage must match the key type (RFC 5280 §4.2.1.3):
        //   RSA: DigitalSignature (ECDHE_RSA auth) + KeyEncipherment (static-RSA exchange, BC660K-GL)
        //   ECC: DigitalSignature (ECDHE_ECDSA auth) + KeyAgreement (ECDH)
        var keyUsage = keyType == KeyType.Ecc
            ? X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement
            : X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment;
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, true));

        var ekuOids = new OidCollection { new("1.3.6.1.5.5.7.3.1") }; // Server Auth
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuOids, false));

        var san = new SubjectAlternativeNameBuilder();
        foreach (var dns in plan.DnsNames)
        {
            san.AddDnsName(dns);
        }

        foreach (var ip in plan.IpAddresses)
        {
            san.AddIpAddress(ip);
        }

        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
    }

    private static void WritePfx(string path, X509Certificate2 certificate)
    {
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var bytes = certificate.Export(X509ContentType.Pfx);
        File.WriteAllBytes(path, bytes);
    }

    private static void WritePem(string path, string header, byte[] data)
    {
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var builder = new StringBuilder();
        builder.AppendLine($"-----BEGIN {header}-----");
        builder.AppendLine(Convert.ToBase64String(data, Base64FormattingOptions.InsertLineBreaks));
        builder.AppendLine($"-----END {header}-----");
        File.WriteAllText(path, builder.ToString());
    }

    private static X509Certificate2 LoadCertificate(string path)
    {
        return X509CertificateLoader.LoadPkcs12FromFile(path, (string?)null, X509KeyStorageFlags.Exportable);
    }

    private sealed record AuthorityPaths(string Directory, string PfxPath, string PublicCertPath)
    {
        public static AuthorityPaths FromRoot(string root, KeyType keyType)
        {
            var dir = Path.Combine(root, "authority");
            var suffix = keyType == KeyType.Ecc ? "-ecc" : "";
            return new AuthorityPaths(
                dir,
                Path.Combine(dir, $"ca{suffix}.pfx"),
                Path.Combine(dir, $"ca{suffix}.crt"));
        }
    }

    private sealed record ServiceCertificatePlan(
        string Key,
        string FriendlyName,
        string Subject,
        IReadOnlyList<string> DnsNames,
        IReadOnlyList<IPAddress> IpAddresses)
    {
        public ServiceCertificatePaths ResolvePaths(string root, KeyType keyType)
        {
            var directory = Path.Combine(root, Key);
            var suffix = keyType == KeyType.Ecc ? "-ecc" : "";
            return new ServiceCertificatePaths(
                directory,
                Path.Combine(directory, $"server{suffix}.pfx"),
                Path.Combine(directory, $"server{suffix}.crt"),
                Path.Combine(directory, $"server{suffix}.key"));
        }
    }

    private sealed record ServiceCertificatePaths(string Directory, string PfxPath, string CertificatePemPath, string PrivateKeyPath)
    {
        public bool IsMissingAny() =>
            !File.Exists(PfxPath) ||
            !File.Exists(CertificatePemPath) ||
            !File.Exists(PrivateKeyPath);
    }

    private static X509Certificate2 EnsurePrivateKeyRsa(X509Certificate2 certificate, RSA rsa)
    {
        if (certificate.HasPrivateKey)
        {
            return certificate;
        }

        var withKey = certificate.CopyWithPrivateKey(rsa);
        certificate.Dispose();
        return withKey;
    }

    private static X509Certificate2 EnsurePrivateKeyEcc(X509Certificate2 certificate, ECDsa ecdsa)
    {
        if (certificate.HasPrivateKey)
        {
            return certificate;
        }

        var withKey = certificate.CopyWithPrivateKey(ecdsa);
        certificate.Dispose();
        return withKey;
    }
}
