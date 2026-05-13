using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>A single payload observed by an echo or mirror service.</summary>
[Table("packets")]
public sealed class PacketRecord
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
    [Column("local_endpoint")]
    public string LocalEndpoint { get; set; } = string.Empty;

    [MaxLength(128)]
    [Column("remote_endpoint")]
    public string RemoteEndpoint { get; set; } = string.Empty;

    [Column("payload_length")]
    public int PayloadLength { get; set; }

    [Column("payload")]
    public byte[] Payload { get; set; } = Array.Empty<byte>();

    /// <summary>
    /// Deprecated. Server-side handler duration in ms; historically misnamed as RTT.
    /// New code should read <see cref="ServiceHandleNs"/>.
    /// </summary>
    [Column("approx_rtt_ms")]
    public double? ApproximateRttMs { get; set; }

    [Column("test_id")]
    public long? TestId { get; set; }

    [Column("run_id")]
    public long? RunId { get; set; }

    /// <summary>
    /// Monotonic receive timestamp in ns (rescaled <see cref="System.Diagnostics.Stopwatch.GetTimestamp"/>).
    /// Comparable only within one process; useful for jitter and ordering.
    /// </summary>
    [Column("recv_monotonic_ns")]
    public long? RecvMonotonicNs { get; set; }

    /// <summary>Server-side receive → log → echo handler duration in nanoseconds.</summary>
    [Column("service_handle_ns")]
    public long? ServiceHandleNs { get; set; }

    /// <summary>Sequence number from the optional client payload framing.</summary>
    [Column("client_seq")]
    public long? ClientSeq { get; set; }

    /// <summary>
    /// Client-side send timestamp from the payload framing, unix-ns. Subject to
    /// client/server clock skew; treat as OWD input, not authoritative wall-clock.
    /// </summary>
    [Column("client_sent_unix_ns")]
    public long? ClientSentUnixNs { get; set; }
}
