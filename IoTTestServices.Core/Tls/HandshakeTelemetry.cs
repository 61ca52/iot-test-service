using System.Text;

namespace IoTTestServices.Core.Tls;

/// <summary>
/// Helpers shared by TLS, HTTPS, and DTLS for shaping handshake telemetry into a
/// <see cref="Packets.HandshakeRecord"/>: cipher arrays to JSON, protocol versions, etc.
/// </summary>
public static class HandshakeTelemetry
{
    /// <summary>Compact JSON int list, e.g. <c>[51,53,49195]</c>.</summary>
    public static string? CiphersToJson(int[]? offered)
    {
        if (offered is null || offered.Length == 0) return null;

        var sb = new StringBuilder(offered.Length * 4 + 2);
        sb.Append('[');
        for (var i = 0; i < offered.Length; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append(offered[i]);
        }
        sb.Append(']');
        return sb.ToString();
    }

    /// <summary>Renders ClientHello legacy_version (major.minor) as "0xMMmm".</summary>
    public static string? FormatClientHelloVersion(byte? major, byte? minor)
    {
        if (major is null || minor is null) return null;
        return $"0x{major:X2}{minor:X2}";
    }

    /// <summary>
    /// Canonical IANA suite name for the persisted <c>negotiated_cipher_suite</c>
    /// column. Falls back to <c>0xXXXX</c> for unknown ids; null when input is null
    /// so the column stays NULL (failure before negotiation, etc.).
    /// </summary>
    public static string? NormalizeCipherSuiteName(int? suiteId) =>
        suiteId is { } id ? CipherSuiteClassifier.FormatSuite(id) : null;

    /// <summary>
    /// Canonical protocol-version string regardless of source stack. Null for
    /// null/whitespace input (failures before negotiation stay NULL, not "").
    ///   SslProtocols.Tls12 / "Tls12" / "Tls13"  -> "TLS1.2" / "TLS1.3"
    ///   BouncyCastle "DTLS 1.2" / "DTLS 1.0"    -> "DTLS1.2" / "DTLS1.0"
    ///   anything else                            -> trimmed + uppercased
    /// </summary>
    public static string? NormalizeProtocolName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;

        var trimmed = raw.Trim();

        // .NET SslProtocols enum names ("Tls12", "Tls13", "Tls11", "Tls", "Ssl3")
        if (trimmed.Equals("Tls13", StringComparison.OrdinalIgnoreCase)) return "TLS1.3";
        if (trimmed.Equals("Tls12", StringComparison.OrdinalIgnoreCase)) return "TLS1.2";
        if (trimmed.Equals("Tls11", StringComparison.OrdinalIgnoreCase)) return "TLS1.1";
        if (trimmed.Equals("Tls",   StringComparison.OrdinalIgnoreCase)) return "TLS1.0";

        // BouncyCastle ProtocolVersion.ToString() inserts a space ("DTLS 1.2");
        // collapse it so the wire format is uniform.
        var collapsed = trimmed.Replace(" ", string.Empty);
        return collapsed.ToUpperInvariant();
    }
}
