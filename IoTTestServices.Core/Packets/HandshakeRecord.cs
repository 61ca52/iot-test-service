using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// One TLS / DTLS / HTTPS handshake attempt and its negotiated parameters. Persisted
/// whether the handshake succeeded or failed.
/// </summary>
[Table("handshakes")]
public sealed class HandshakeRecord
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("started_utc")]
    public DateTime StartedUtc { get; set; }

    [Column("completed_utc")]
    public DateTime? CompletedUtc { get; set; }

    [Column("duration_ms")]
    public double? DurationMs { get; set; }

    [MaxLength(64)]
    [Column("service")]
    public string ServiceName { get; set; } = string.Empty;

    [Column("protocol")]
    public TransportProtocol Protocol { get; set; }

    [MaxLength(128)]
    [Column("remote_endpoint")]
    public string RemoteEndpoint { get; set; } = string.Empty;

    /// <summary>"success", "failed", "timeout" or "cancelled". Always present.</summary>
    [MaxLength(16)]
    [Column("outcome")]
    public string Outcome { get; set; } = string.Empty;

    /// <summary>ClientHello legacy_version, e.g. "0x0303" (TLS 1.2) or "DTLS1.2".</summary>
    [MaxLength(32)]
    [Column("client_hello_version")]
    public string? ClientHelloVersion { get; set; }

    [Column("offered_cipher_count")]
    public int? OfferedCipherCount { get; set; }

    /// <summary>JSON array of offered cipher suite ids, e.g. <c>[51,53,49195]</c>.</summary>
    [Column("offered_ciphers_json", TypeName = "TEXT")]
    public string? OfferedCiphersJson { get; set; }

    [MaxLength(32)]
    [Column("negotiated_protocol")]
    public string? NegotiatedProtocol { get; set; }

    [MaxLength(96)]
    [Column("negotiated_cipher_suite")]
    public string? NegotiatedCipherSuite { get; set; }

    [Column("negotiated_cipher_suite_id")]
    public int? NegotiatedCipherSuiteId { get; set; }

    /// <summary>"RSA" / "ECC" / null when no cert was selected.</summary>
    [MaxLength(8)]
    [Column("server_cert_type")]
    public string? ServerCertType { get; set; }

    /// <summary>True when the legacy static-RSA cipher policy was activated.</summary>
    [Column("legacy_cipher_used")]
    public bool? LegacyCipherUsed { get; set; }

    /// <summary>True when a DTLS HelloVerifyRequest cookie exchange was used.</summary>
    [Column("hello_verify_used")]
    public bool? HelloVerifyUsed { get; set; }

    /// <summary>DTLS CCS+Finished retransmit count after handshake completion.</summary>
    [Column("post_handshake_retransmits")]
    public int? PostHandshakeRetransmits { get; set; }

    /// <summary>DTLS ClientHello retransmits accepted by the server-side throttle.</summary>
    [Column("client_hello_retransmits")]
    public int? ClientHelloRetransmits { get; set; }

    /// <summary>TLS / DTLS alert level on failure (1=warning, 2=fatal).</summary>
    [Column("alert_level")]
    public int? AlertLevel { get; set; }

    [MaxLength(64)]
    [Column("alert_description")]
    public string? AlertDescription { get; set; }

    [Column("failure_detail", TypeName = "TEXT")]
    public string? FailureDetail { get; set; }

    [Column("run_id")]
    public long? RunId { get; set; }
}
