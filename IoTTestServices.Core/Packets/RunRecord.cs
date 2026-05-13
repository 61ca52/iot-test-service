using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// A logical experiment / measurement campaign. Packets, failures and handshakes
/// recorded while the run is open inherit its <see cref="Id"/>.
/// </summary>
[Table("runs")]
public sealed class RunRecord
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [MaxLength(128)]
    [Column("label")]
    public string? Label { get; set; }

    [Column("started_utc")]
    public DateTime StartedUtc { get; set; }

    /// <summary>NULL while the run is open.</summary>
    [Column("ended_utc")]
    public DateTime? EndedUtc { get; set; }

    [MaxLength(128)]
    [Column("modem_model")]
    public string? ModemModel { get; set; }

    [MaxLength(128)]
    [Column("modem_firmware")]
    public string? ModemFirmware { get; set; }

    [MaxLength(32)]
    [Column("imei")]
    public string? Imei { get; set; }

    [MaxLength(32)]
    [Column("iccid")]
    public string? Iccid { get; set; }

    [MaxLength(8)]
    [Column("operator_mcc")]
    public string? OperatorMcc { get; set; }

    [MaxLength(8)]
    [Column("operator_mnc")]
    public string? OperatorMnc { get; set; }

    [MaxLength(128)]
    [Column("apn")]
    public string? Apn { get; set; }

    /// <summary>Radio access technology, e.g. "NB-IoT", "LTE-M", "LTE", "2G".</summary>
    [MaxLength(32)]
    [Column("rat")]
    public string? Rat { get; set; }

    [MaxLength(64)]
    [Column("sim_label")]
    public string? SimLabel { get; set; }

    [MaxLength(128)]
    [Column("vpn_endpoint")]
    public string? VpnEndpoint { get; set; }

    [MaxLength(64)]
    [Column("server_build_sha")]
    public string? ServerBuildSha { get; set; }

    [MaxLength(32)]
    [Column("schema_version")]
    public string? SchemaVersion { get; set; }

    /// <summary>
    /// Remote endpoint ("ip:port") matched verbatim against
    /// <see cref="PacketRecord.RemoteEndpoint"/> to bind non-HTTP traffic.
    /// </summary>
    [MaxLength(128)]
    [Column("client_bind_remote")]
    public string? ClientBindRemote { get; set; }

    /// <summary>Lenient remote-IP binding for traffic with unstable source ports (NAT'd UDP).</summary>
    [MaxLength(64)]
    [Column("client_bind_remote_ip")]
    public string? ClientBindRemoteIp { get; set; }

    [Column("notes_json", TypeName = "TEXT")]
    public string? NotesJson { get; set; }
}
