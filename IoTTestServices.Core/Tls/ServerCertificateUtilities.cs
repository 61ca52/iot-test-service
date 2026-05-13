using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.Versioning;

namespace IoTTestServices.Core.Tls;

/// <summary>Shared helpers for TLS/HTTPS/DTLS server certificate handling.</summary>
public static class ServerCertificateUtilities
{
    private const string OidEcPublicKey = "1.2.840.10045.2.1";
    private const string OidRsaEncryption = "1.2.840.113549.1.1.1";

    /// <summary>"RSA", "ECC", "Unknown", or "None".</summary>
    public static string GetCertType(X509Certificate? cert) => cert?.GetKeyAlgorithm() switch
    {
        null => "None",
        OidEcPublicKey => "ECC",
        OidRsaEncryption => "RSA",
        _ => "Unknown"
    };

    /// <summary>
    /// CipherSuitesPolicy adding legacy static-RSA alongside modern ECDHE for
    /// constrained devices (BC660K-GL). Linux-only; needs OpenSSL SECLEVEL &lt;= 1.
    /// </summary>
    [SupportedOSPlatform("linux")]
    public static CipherSuitesPolicy BuildLegacyCipherSuitesPolicy() => new(new[]
    {
        // Modern ECDHE (forward secrecy)
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        // Legacy static-RSA (BC660K-GL)
        TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,
        // TLS 1.3
        TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    });

    /// <summary>Detail block written to the failure record on handshake errors.</summary>
    public static string BuildHandshakeFailureDetail(
        X509Certificate2 cert, int[]? offeredSuites, bool legacyCiphersEnabled)
    {
        var parts = new List<string>
        {
            $"Server cert type: {GetCertType(cert)} ({cert.Subject})",
            $"Legacy ciphers enabled: {legacyCiphersEnabled}"
        };

        if (offeredSuites is { Length: > 0 })
        {
            parts.Add($"Client offered {offeredSuites.Length} cipher suites:");
            parts.Add(CipherSuiteClassifier.FormatAllSuites(offeredSuites));
            parts.Add($"Analysis: {CipherSuiteClassifier.Describe(offeredSuites)}");
        }
        else
        {
            parts.Add("Client cipher suites: unknown (could not parse ClientHello)");
        }

        return string.Join("\n", parts);
    }

    /// <summary>
    /// Self-signed RSA-2048 or ECC P-256 cert, used when no cert file is configured.
    /// Suitable for an SslStream-based echo / mirror server.
    /// </summary>
    public static X509Certificate2 GenerateSelfSigned(string subjectCommonName, bool useEcc)
    {
        if (useEcc)
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest($"CN={subjectCommonName}", ecdsa, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement,
                critical: false));

            var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
        }
        else
        {
            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest($"CN={subjectCommonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                critical: false));

            var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
        }
    }
}
