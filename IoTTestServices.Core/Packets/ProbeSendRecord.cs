using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// One server-initiated probe datagram. Replies come back through the normal echo
/// path and are correlated by <see cref="PacketRecord.ClientSeq"/>.
/// </summary>
[Table("probe_sends")]
public sealed class ProbeSendRecord
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("run_id")]
    public long? RunId { get; set; }

    /// <summary>One batch of probes from a single API call (UUID).</summary>
    [MaxLength(64)]
    [Column("batch_id")]
    public string BatchId { get; set; } = string.Empty;

    [Column("protocol")]
    public TransportProtocol Protocol { get; set; }

    [MaxLength(128)]
    [Column("target")]
    public string Target { get; set; } = string.Empty;

    [Column("sent_utc")]
    public DateTime SentUtc { get; set; }

    /// <summary>Monotonic send timestamp (ns), aligned with <see cref="PacketRecord.RecvMonotonicNs"/>.</summary>
    [Column("sent_monotonic_ns")]
    public long? SentMonotonicNs { get; set; }

    [Column("sequence")]
    public long Sequence { get; set; }

    [Column("payload_length")]
    public int PayloadLength { get; set; }

    /// <summary>"sent", "failed", or "cancelled".</summary>
    [MaxLength(16)]
    [Column("status")]
    public string Status { get; set; } = "sent";

    [MaxLength(512)]
    [Column("error")]
    public string? Error { get; set; }
}
