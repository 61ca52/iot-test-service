using IoTTestServices.Core.Tls;

namespace IoTTestServices.Tests;

/// <summary>
/// Verifies that TLS / HTTPS / DTLS all collapse to the same canonical
/// strings on disk, so cross-protocol research queries can join on
/// <c>negotiated_protocol</c> and <c>negotiated_cipher_suite</c> directly.
/// </summary>
public sealed class HandshakeTelemetryTests
{
    [Theory]
    [InlineData("Tls12",   "TLS1.2")]
    [InlineData("Tls13",   "TLS1.3")]
    [InlineData("Tls11",   "TLS1.1")]
    [InlineData("Tls",     "TLS1.0")]
    [InlineData("DTLS 1.2","DTLS1.2")]    // BouncyCastle ProtocolVersion.ToString()
    [InlineData("DTLS 1.0","DTLS1.0")]
    public void NormalizeProtocolName_collapses_known_forms(string raw, string expected)
    {
        Assert.Equal(expected, HandshakeTelemetry.NormalizeProtocolName(raw));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void NormalizeProtocolName_returns_null_for_empty_input(string? raw)
    {
        Assert.Null(HandshakeTelemetry.NormalizeProtocolName(raw));
    }

    [Theory]
    [InlineData(0x1301, "TLS_AES_128_GCM_SHA256")]      // TLS 1.3
    [InlineData(0x1303, "TLS_CHACHA20_POLY1305_SHA256")]
    [InlineData(0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")]
    [InlineData(0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8")]
    [InlineData(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA")] // BC660K-GL
    [InlineData(0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")]
    public void NormalizeCipherSuiteName_returns_iana_form_for_known_ids(int suiteId, string expected)
    {
        Assert.Equal(expected, HandshakeTelemetry.NormalizeCipherSuiteName(suiteId));
    }

    [Fact]
    public void NormalizeCipherSuiteName_returns_hex_for_unknown_id()
    {
        Assert.Equal("0xFEED", HandshakeTelemetry.NormalizeCipherSuiteName(0xFEED));
    }

    [Fact]
    public void NormalizeCipherSuiteName_returns_null_for_null_input()
    {
        Assert.Null(HandshakeTelemetry.NormalizeCipherSuiteName(null));
    }

    [Fact]
    public void CiphersToJson_produces_compact_array_for_offered_suites()
    {
        Assert.Equal("[51,53,49195]", HandshakeTelemetry.CiphersToJson(new[] { 51, 53, 49195 }));
    }

    [Fact]
    public void CiphersToJson_returns_null_for_empty_or_missing()
    {
        Assert.Null(HandshakeTelemetry.CiphersToJson(null));
        Assert.Null(HandshakeTelemetry.CiphersToJson(Array.Empty<int>()));
    }
}
