using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// Frozen per-run-per-protocol aggregate. Computed at <c>POST /runs/{id}/end</c>
/// (or via <c>POST /runs/{id}/recompute-summary</c>).
/// </summary>
[Table("run_summaries")]
public sealed class RunSummaryRecord
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("run_id")]
    public long RunId { get; set; }

    [Column("protocol")]
    public TransportProtocol Protocol { get; set; }

    [Column("computed_utc")]
    public DateTime ComputedUtc { get; set; }

    [Column("first_packet_utc")]
    public DateTime? FirstPacketUtc { get; set; }

    [Column("last_packet_utc")]
    public DateTime? LastPacketUtc { get; set; }

    [Column("packets")]
    public int Packets { get; set; }

    /// <summary>Distinct <see cref="TestRecord.Id"/> values seen for this run/protocol.</summary>
    [Column("sessions")]
    public int Sessions { get; set; }

    /// <summary>Packets that carried the optional <see cref="PayloadFraming"/> prefix.</summary>
    [Column("framed_packets")]
    public int FramedPackets { get; set; }

    [Column("failures")]
    public int Failures { get; set; }

    [Column("handshakes_success")]
    public int HandshakesSuccess { get; set; }

    [Column("handshakes_failed")]
    public int HandshakesFailed { get; set; }

    [Column("handshakes_timeout")]
    public int HandshakesTimeout { get; set; }

    [Column("handshake_avg_ms")]
    public double? HandshakeAvgMs { get; set; }

    [Column("service_handle_avg_ns")]
    public double? ServiceHandleAvgNs { get; set; }

    [Column("owd_samples")]
    public int OwdSamples { get; set; }

    [Column("owd_ms_avg")]
    public double? OwdMsAvg { get; set; }

    [Column("owd_ms_p50")]
    public double? OwdMsP50 { get; set; }

    [Column("owd_ms_p95")]
    public double? OwdMsP95 { get; set; }

    [Column("bytes_total")]
    public long BytesTotal { get; set; }
}
