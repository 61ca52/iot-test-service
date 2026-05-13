using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Packets;

/// <summary>
/// Snapshot of the server environment at the moment a <see cref="RunRecord"/> was
/// created. Captured automatically so research exports are self-describing.
/// </summary>
[Table("run_environments")]
public sealed class RunEnvironmentRecord
{
    [Key]
    [Column("run_id")]
    public long RunId { get; set; }

    [Column("captured_utc")]
    public DateTime CapturedUtc { get; set; }

    [MaxLength(128)]
    [Column("hostname")]
    public string? Hostname { get; set; }

    [MaxLength(256)]
    [Column("os")]
    public string? Os { get; set; }

    [MaxLength(128)]
    [Column("dotnet_version")]
    public string? DotnetVersion { get; set; }

    [MaxLength(128)]
    [Column("server_build")]
    public string? ServerBuild { get; set; }

    [MaxLength(64)]
    [Column("server_assembly_version")]
    public string? ServerAssemblyVersion { get; set; }

    [MaxLength(64)]
    [Column("schema_version")]
    public string? SchemaVersion { get; set; }

    [MaxLength(96)]
    [Column("rsa_cert_fingerprint")]
    public string? RsaCertFingerprint { get; set; }

    [MaxLength(96)]
    [Column("ecc_cert_fingerprint")]
    public string? EccCertFingerprint { get; set; }

    [MaxLength(96)]
    [Column("ca_rsa_fingerprint")]
    public string? CaRsaFingerprint { get; set; }

    [MaxLength(96)]
    [Column("ca_ecc_fingerprint")]
    public string? CaEccFingerprint { get; set; }

    [MaxLength(64)]
    [Column("vpn_interface")]
    public string? VpnInterface { get; set; }

    [MaxLength(64)]
    [Column("vpn_ipv4")]
    public string? VpnIpv4 { get; set; }

    [Column("vpn_connected")]
    public bool? VpnConnected { get; set; }

    /// <summary>Free-form JSON for whatever else gets captured (MTU probes, NTP state, etc.).</summary>
    [Column("extras_json", TypeName = "TEXT")]
    public string? ExtrasJson { get; set; }
}
