using IoTTestServices.Core.Packets;
using Microsoft.EntityFrameworkCore;

namespace IoTTestServices.Core.Storage;

public sealed class EchoDbContext : DbContext
{
    public EchoDbContext(DbContextOptions<EchoDbContext> options) : base(options) { }

    public DbSet<PacketRecord> Packets => Set<PacketRecord>();
    public DbSet<TestRecord> Tests => Set<TestRecord>();
    public DbSet<FailureRecord> Failures => Set<FailureRecord>();
    public DbSet<RunRecord> Runs => Set<RunRecord>();
    public DbSet<HandshakeRecord> Handshakes => Set<HandshakeRecord>();
    public DbSet<RunEnvironmentRecord> RunEnvironments => Set<RunEnvironmentRecord>();
    public DbSet<RunSummaryRecord> RunSummaries => Set<RunSummaryRecord>();
    public DbSet<ProbeSendRecord> ProbeSends => Set<ProbeSendRecord>();
    public DbSet<MetaRecord> Meta => Set<MetaRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var packets = modelBuilder.Entity<PacketRecord>();
        packets.HasKey(x => x.Id);
        packets.Property(x => x.TimestampUtc).IsRequired();
        packets.Property(x => x.ServiceName).IsRequired().HasMaxLength(64);
        packets.Property(x => x.LocalEndpoint).IsRequired().HasMaxLength(128);
        packets.Property(x => x.RemoteEndpoint).IsRequired().HasMaxLength(128);
        packets.Property(x => x.PayloadLength).IsRequired();
        packets.HasIndex(x => x.TimestampUtc);
        packets.HasIndex(x => x.ServiceName);
        packets.HasIndex(x => x.Protocol);
        packets.HasIndex(x => x.TestId);
        packets.HasIndex(x => x.RunId);

        var tests = modelBuilder.Entity<TestRecord>();
        tests.HasKey(x => x.Id);
        tests.Property(x => x.ServiceName).IsRequired().HasMaxLength(64);
        tests.Property(x => x.RemoteEndpoint).IsRequired().HasMaxLength(128);
        tests.Property(x => x.PayloadHash).IsRequired().HasMaxLength(128);
        tests.Property(x => x.StartedUtc).IsRequired();
        tests.Property(x => x.LastActivityUtc).IsRequired();
        tests.Property(x => x.PacketCount).IsRequired();
        tests.HasIndex(x => new { x.ServiceName, x.Protocol, x.RemoteEndpoint, x.PayloadHash });
        tests.HasIndex(x => x.RunId);

        var failures = modelBuilder.Entity<FailureRecord>();
        failures.HasKey(x => x.Id);
        failures.Property(x => x.TimestampUtc).IsRequired();
        failures.Property(x => x.ServiceName).IsRequired().HasMaxLength(64);
        failures.Property(x => x.RemoteEndpoint).IsRequired().HasMaxLength(128);
        failures.Property(x => x.Stage).IsRequired().HasMaxLength(128);
        failures.Property(x => x.Error).IsRequired().HasMaxLength(512);
        failures.Property(x => x.ExceptionType).HasMaxLength(128);
        failures.Property(x => x.InnerExceptionType).HasMaxLength(128);
        failures.Property(x => x.Detail).HasColumnType("TEXT");
        failures.HasIndex(x => x.TimestampUtc);
        failures.HasIndex(x => x.ServiceName);
        failures.HasIndex(x => x.Protocol);
        failures.HasIndex(x => x.RunId);

        var runs = modelBuilder.Entity<RunRecord>();
        runs.HasKey(x => x.Id);
        runs.Property(x => x.StartedUtc).IsRequired();
        runs.Property(x => x.NotesJson).HasColumnType("TEXT");
        runs.HasIndex(x => x.StartedUtc);
        runs.HasIndex(x => x.EndedUtc);
        runs.HasIndex(x => x.ClientBindRemote);
        runs.HasIndex(x => x.ClientBindRemoteIp);

        var meta = modelBuilder.Entity<MetaRecord>();
        meta.HasKey(x => x.Key);
        meta.Property(x => x.Key).HasMaxLength(64);
        meta.Property(x => x.Value).HasColumnType("TEXT");
        meta.Property(x => x.UpdatedUtc).IsRequired();

        var envs = modelBuilder.Entity<RunEnvironmentRecord>();
        envs.HasKey(x => x.RunId);
        envs.Property(x => x.CapturedUtc).IsRequired();
        envs.Property(x => x.ExtrasJson).HasColumnType("TEXT");

        var summaries = modelBuilder.Entity<RunSummaryRecord>();
        summaries.HasKey(x => x.Id);
        summaries.Property(x => x.ComputedUtc).IsRequired();
        summaries.HasIndex(x => new { x.RunId, x.Protocol }).IsUnique();

        var probes = modelBuilder.Entity<ProbeSendRecord>();
        probes.HasKey(x => x.Id);
        probes.Property(x => x.BatchId).IsRequired().HasMaxLength(64);
        probes.Property(x => x.Target).IsRequired().HasMaxLength(128);
        probes.Property(x => x.Status).IsRequired().HasMaxLength(16);
        probes.HasIndex(x => x.RunId);
        probes.HasIndex(x => x.BatchId);
        probes.HasIndex(x => x.SentUtc);

        var handshakes = modelBuilder.Entity<HandshakeRecord>();
        handshakes.HasKey(x => x.Id);
        handshakes.Property(x => x.StartedUtc).IsRequired();
        handshakes.Property(x => x.ServiceName).IsRequired().HasMaxLength(64);
        handshakes.Property(x => x.RemoteEndpoint).IsRequired().HasMaxLength(128);
        handshakes.Property(x => x.Outcome).IsRequired().HasMaxLength(16);
        handshakes.Property(x => x.OfferedCiphersJson).HasColumnType("TEXT");
        handshakes.Property(x => x.FailureDetail).HasColumnType("TEXT");
        handshakes.HasIndex(x => x.StartedUtc);
        handshakes.HasIndex(x => x.ServiceName);
        handshakes.HasIndex(x => x.Protocol);
        handshakes.HasIndex(x => x.Outcome);
        handshakes.HasIndex(x => x.RunId);
    }
}
