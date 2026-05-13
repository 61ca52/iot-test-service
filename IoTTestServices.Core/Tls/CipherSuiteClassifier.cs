namespace IoTTestServices.Core.Tls;

/// <summary>
/// Classifies TLS cipher suites into RSA / ECDSA / static-RSA buckets so TLS, HTTPS,
/// and DTLS can pick a server certificate from a peeked ClientHello.
/// </summary>
public static class CipherSuiteClassifier
{
    // ECDSA suites: require an ECC cert.
    private static readonly HashSet<int> EcdsaSuites = new()
    {
        0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xC023, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
        0xC024, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
        0xC009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
        0xC00A, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    };

    // RSA suites: require an RSA cert.
    private static readonly HashSet<int> RsaSuites = new()
    {
        // ECDHE_RSA: forward secrecy + RSA cert
        0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xC027, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
        0xC028, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
        0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        0xC014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        // Static-RSA: no forward secrecy; only option on some constrained modems
        0x009C, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x009D, // TLS_RSA_WITH_AES_256_GCM_SHA384
        0x003C, // TLS_RSA_WITH_AES_128_CBC_SHA256
        0x003D, // TLS_RSA_WITH_AES_256_CBC_SHA256
        0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA      (BC660K-GL)
        0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA      (BC660K-GL)
        0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA     (BC660K-GL)
    };

    // Static-RSA subset: premaster encrypted with the server RSA pubkey, no FS.
    // The only option on some NB-IoT modems (BC660K-GL).
    private static readonly HashSet<int> StaticRsaSuites = new()
    {
        0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A,
    };

    // IANA cipher suite names by numeric code point. Used by every protocol so
    // the persisted negotiated_cipher_suite string is uniform regardless of
    // which stack negotiated. Unknown ids render as 0xXXXX.
    private static readonly Dictionary<int, string> SuiteNames = new()
    {
        // TLS 1.3 (RFC 8446) - TLS_AEAD_HASH form
        [0x1301] = "TLS_AES_128_GCM_SHA256",
        [0x1302] = "TLS_AES_256_GCM_SHA384",
        [0x1303] = "TLS_CHACHA20_POLY1305_SHA256",
        [0x1304] = "TLS_AES_128_CCM_SHA256",
        [0x1305] = "TLS_AES_128_CCM_8_SHA256",

        // TLS 1.2 ECDHE_ECDSA
        [0xC02B] = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        [0xC02C] = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        [0xC023] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        [0xC024] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        [0xC009] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        [0xC00A] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",

        // TLS 1.2 ECDHE_ECDSA CCM (RFC 7251) - common on cellular IoT modems
        [0xC0AC] = "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        [0xC0AD] = "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        [0xC0AE] = "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        [0xC0AF] = "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",

        // TLS 1.2 ECDHE_RSA
        [0xC02F] = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        [0xC030] = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        [0xC027] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        [0xC028] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        [0xC013] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        [0xC014] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",

        // TLS 1.2 ChaCha20-Poly1305 (RFC 7905)
        [0xCCA8] = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xCCA9] = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",

        // TLS 1.2 RSA (static and ECDHE-less)
        [0x009C] = "TLS_RSA_WITH_AES_128_GCM_SHA256",
        [0x009D] = "TLS_RSA_WITH_AES_256_GCM_SHA384",
        [0x003C] = "TLS_RSA_WITH_AES_128_CBC_SHA256",
        [0x003D] = "TLS_RSA_WITH_AES_256_CBC_SHA256",
        [0x002F] = "TLS_RSA_WITH_AES_128_CBC_SHA",
        [0x0035] = "TLS_RSA_WITH_AES_256_CBC_SHA",
        [0x000A] = "TLS_RSA_WITH_3DES_EDE_CBC_SHA",

        // TLS 1.2 PSK (DTLS-popular for constrained devices)
        [0x008C] = "TLS_PSK_WITH_AES_128_CBC_SHA",
        [0x008D] = "TLS_PSK_WITH_AES_256_CBC_SHA",
        [0x00A8] = "TLS_PSK_WITH_AES_128_GCM_SHA256",
        [0x00A9] = "TLS_PSK_WITH_AES_256_GCM_SHA384",
        [0xC0A4] = "TLS_PSK_WITH_AES_128_CCM",
        [0xC0A8] = "TLS_PSK_WITH_AES_128_CCM_8",
    };

    public static bool HasEcdsaSuites(int[] offered) => offered.Any(EcdsaSuites.Contains);

    public static bool HasRsaSuites(int[] offered) => offered.Any(RsaSuites.Contains);

    /// <summary>
    /// True when the client only offers static-RSA suites (no ECDHE_RSA). Server
    /// must use RSA cert with legacy cipher suites enabled (BC660K-GL).
    /// </summary>
    public static bool HasOnlyStaticRsaSuites(int[] offered)
    {
        var rsaOffered = offered.Where(RsaSuites.Contains).ToArray();
        return rsaOffered.Length > 0 && rsaOffered.All(StaticRsaSuites.Contains);
    }

    public static bool IsStaticRsaSuite(int suite) => StaticRsaSuites.Contains(suite);

    /// <summary>One-line summary for logs.</summary>
    public static string Describe(int[] offered)
    {
        var ecdsa = offered.Count(EcdsaSuites.Contains);
        var rsa = offered.Count(RsaSuites.Contains);
        var staticRsa = offered.Count(StaticRsaSuites.Contains);
        var unknown = offered.Length - ecdsa - rsa;
        return $"total={offered.Length}, ECDSA={ecdsa}, RSA={rsa} (static={staticRsa}), other={unknown}";
    }

    public static string FormatSuite(int suite) =>
        SuiteNames.TryGetValue(suite, out var name) ? name : $"0x{suite:X4}";

    /// <summary>Comma-separated list of all offered suites, for debug logs.</summary>
    public static string FormatAllSuites(int[] offered) =>
        string.Join(", ", offered.Select(s => $"0x{s:X4}({FormatSuite(s)})"));
}
