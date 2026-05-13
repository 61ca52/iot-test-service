using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// A logical test: packets sharing the same payload + remote endpoint within a
/// three-minute inactivity window. Maintained by the packet store.
/// </summary>
[Table("tests")]
public sealed class TestRecord
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [MaxLength(64)]
    [Column("service")]
    public string ServiceName { get; set; } = string.Empty;

    [Column("protocol")]
    public TransportProtocol Protocol { get; set; }

    [MaxLength(128)]
    [Column("remote_endpoint")]
    public string RemoteEndpoint { get; set; } = string.Empty;

    /// <summary>Lowercase hex SHA-256 of the payload.</summary>
    [MaxLength(128)]
    [Column("payload_hash")]
    public string PayloadHash { get; set; } = string.Empty;

    [Column("started_utc")]
    public DateTime StartedUtc { get; set; }

    [Column("last_activity_utc")]
    public DateTime LastActivityUtc { get; set; }

    [Column("packet_count")]
    public int PacketCount { get; set; }

    [Column("run_id")]
    public long? RunId { get; set; }
}
