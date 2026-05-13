using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace IoTTestServices.Core.Storage;

/// <summary>Key-value bag for database-level metadata (one row per key).</summary>
[Table("meta")]
public sealed class MetaRecord
{
    [Key]
    [MaxLength(64)]
    [Column("key")]
    public string Key { get; set; } = string.Empty;

    [Column("value", TypeName = "TEXT")]
    public string? Value { get; set; }

    [Column("updated_utc")]
    public DateTime UpdatedUtc { get; set; }
}

/// <summary>Well-known <see cref="MetaRecord.Key"/>s.</summary>
public static class MetaKeys
{
    public const string SchemaVersion = "schema_version";
    public const string FirstInitializedUtc = "first_initialized_utc";
    public const string LastMigratedUtc = "last_migrated_utc";
    public const string LastMigratedBy = "last_migrated_by";

    /// <summary>
    /// Wall-clock anchor (unix-ns) for the current process's Stopwatch. Combined
    /// with a row's <c>recv_monotonic_ns</c>, gives approximate wall time across
    /// server restarts: <c>wall_ns ≈ process_epoch + recv_monotonic_ns</c>.
    /// </summary>
    public const string ProcessEpochUnixNs = "process_epoch_unix_ns";
}
