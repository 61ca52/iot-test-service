using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>A failed connection or handshake attempt, surfaced on the dashboards.</summary>
[Table("failures")]
public sealed class FailureRecord
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("timestamp_utc")]
    public DateTime TimestampUtc { get; set; }

    [MaxLength(64)]
    [Column("service")]
    public string ServiceName { get; set; } = string.Empty;

    [Column("protocol")]
    public TransportProtocol Protocol { get; set; }

    [MaxLength(128)]
    [Column("remote_endpoint")]
    public string RemoteEndpoint { get; set; } = string.Empty;

    [MaxLength(128)]
    [Column("stage")]
    public string Stage { get; set; } = string.Empty;

    [MaxLength(512)]
    [Column("error")]
    public string Error { get; set; } = string.Empty;

    [MaxLength(128)]
    [Column("exception_type")]
    public string? ExceptionType { get; set; }

    [MaxLength(128)]
    [Column("inner_exception_type")]
    public string? InnerExceptionType { get; set; }

    [Column("detail", TypeName = "TEXT")]
    public string? Detail { get; set; }

    [Column("run_id")]
    public long? RunId { get; set; }
}
