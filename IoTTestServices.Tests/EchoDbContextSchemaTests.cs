using IoTTestServices.Core.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace IoTTestServices.Tests;

/// <summary>
/// Spins up an in-memory SQLite database via the EchoDbContext and asserts the
/// on-disk shape matches schema_version 6: every expected table is created, run
/// + timing columns exist on packets, additive ALTER columns are addressable.
/// A future schema change that drops one of these without bumping
/// <see cref="MetaKeys.SchemaVersion"/> breaks here loudly instead of silently
/// corrupting research datasets.
/// </summary>
public sealed class EchoDbContextSchemaTests
{
    private static EchoDbContext NewInMemoryContext(out SqliteConnection connection)
    {
        // Connection-scoped :memory: keeps the DB alive for EnsureCreated +
        // queries below to see the same underlying file.
        connection = new SqliteConnection("DataSource=:memory:");
        connection.Open();
        var options = new DbContextOptionsBuilder<EchoDbContext>()
            .UseSqlite(connection)
            .Options;
        var ctx = new EchoDbContext(options);
        ctx.Database.EnsureCreated();
        return ctx;
    }

    private static List<string> ListTables(SqliteConnection conn)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name";
        using var rdr = cmd.ExecuteReader();
        var names = new List<string>();
        while (rdr.Read()) names.Add(rdr.GetString(0));
        return names;
    }

    private static List<string> ListColumns(SqliteConnection conn, string table)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT name FROM pragma_table_info('{table}') ORDER BY cid";
        using var rdr = cmd.ExecuteReader();
        var names = new List<string>();
        while (rdr.Read()) names.Add(rdr.GetString(0));
        return names;
    }

    [Fact]
    public void Fresh_database_creates_every_phase_table()
    {
        using var ctx = NewInMemoryContext(out var conn);
        try
        {
            var tables = ListTables(conn);

            // Every schema generation contributed at least one new table; assert
            // they all land here so an EnsureCreated regression fails loudly.
            Assert.Contains("packets", tables);
            Assert.Contains("tests", tables);
            Assert.Contains("failures", tables);
            Assert.Contains("runs", tables);
            Assert.Contains("handshakes", tables);
            Assert.Contains("run_environments", tables);
            Assert.Contains("meta", tables);
            Assert.Contains("run_summaries", tables);
            Assert.Contains("probe_sends", tables);
        }
        finally
        {
            conn.Dispose();
        }
    }

    [Fact]
    public void Packets_table_carries_phase_C_timing_and_framing_columns()
    {
        using var ctx = NewInMemoryContext(out var conn);
        try
        {
            var cols = ListColumns(conn, "packets");
            Assert.Contains("run_id", cols);
            Assert.Contains("recv_monotonic_ns", cols);
            Assert.Contains("service_handle_ns", cols);
            Assert.Contains("client_seq", cols);
            Assert.Contains("client_sent_unix_ns", cols);
            Assert.Contains("test_id", cols);
            Assert.Contains("approx_rtt_ms", cols); // legacy, kept for compat
        }
        finally
        {
            conn.Dispose();
        }
    }

    [Fact]
    public void Tests_and_failures_carry_run_id()
    {
        using var ctx = NewInMemoryContext(out var conn);
        try
        {
            Assert.Contains("run_id", ListColumns(conn, "tests"));
            Assert.Contains("run_id", ListColumns(conn, "failures"));
        }
        finally
        {
            conn.Dispose();
        }
    }

    [Fact]
    public void Handshake_record_carries_dtls_retransmit_columns()
    {
        using var ctx = NewInMemoryContext(out var conn);
        try
        {
            var cols = ListColumns(conn, "handshakes");
            Assert.Contains("client_hello_retransmits", cols);
            Assert.Contains("post_handshake_retransmits", cols);
            Assert.Contains("hello_verify_used", cols);
            Assert.Contains("negotiated_cipher_suite", cols);
            Assert.Contains("negotiated_cipher_suite_id", cols);
        }
        finally
        {
            conn.Dispose();
        }
    }

    [Fact]
    public void Run_summaries_unique_index_prevents_duplicate_protocol_rows()
    {
        using var ctx = NewInMemoryContext(out var conn);
        try
        {
            // Insert two rows with the same (run_id, protocol); the second must fail.
            // That's the contract ReplaceRunSummaryAsync depends on.
            using var first = conn.CreateCommand();
            first.CommandText = "INSERT INTO run_summaries (run_id, protocol, computed_utc, packets, sessions, framed_packets, failures, handshakes_success, handshakes_failed, handshakes_timeout, owd_samples, bytes_total) " +
                                "VALUES (1, 0, '2026-01-01T00:00:00Z', 0, 0, 0, 0, 0, 0, 0, 0, 0)";
            first.ExecuteNonQuery();

            using var second = conn.CreateCommand();
            second.CommandText = first.CommandText;
            var ex = Assert.Throws<SqliteException>(() => second.ExecuteNonQuery());
            Assert.Contains("UNIQUE", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            conn.Dispose();
        }
    }
}
