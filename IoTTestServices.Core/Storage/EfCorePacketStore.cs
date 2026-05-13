using System.Security.Cryptography;
using System.Text;
using IoTTestServices.Core.Packets;
using Microsoft.EntityFrameworkCore;

namespace IoTTestServices.Core.Storage;

/// <summary>SQLite-backed <see cref="IPacketStore"/>.</summary>
public sealed class EfCorePacketStore : IPacketStore
{
    private static readonly TimeSpan TestInactivityThreshold = TimeSpan.FromMinutes(3);

    private readonly IDbContextFactory<EchoDbContext> _contextFactory;

    public EfCorePacketStore(IDbContextFactory<EchoDbContext> contextFactory)
    {
        _contextFactory = contextFactory;
    }

    public async Task AddAsync(PacketRecord packet, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);

        // Group into a logical test by (payload, protocol, remote, run).
        var now = packet.TimestampUtc == default ? DateTime.UtcNow : packet.TimestampUtc;
        packet.TimestampUtc = now;

        var payloadHash = ComputePayloadHash(packet.Payload);

        // Scope tests to the active run so two runs from the same modem with the
        // same payload don't merge.
        var runId = packet.RunId;
        var existingTest = await db.Tests
            .Where(t => t.ServiceName == packet.ServiceName
                        && t.Protocol == packet.Protocol
                        && t.RemoteEndpoint == packet.RemoteEndpoint
                        && t.PayloadHash == payloadHash
                        && t.RunId == runId)
            .OrderByDescending(t => t.LastActivityUtc)
            .FirstOrDefaultAsync(ct);

        if (existingTest is not null &&
            now - existingTest.LastActivityUtc < TestInactivityThreshold)
        {
            existingTest.LastActivityUtc = now;
            existingTest.PacketCount += 1;
            packet.TestId = existingTest.Id;
        }
        else
        {
            var test = new TestRecord
            {
                ServiceName = packet.ServiceName,
                Protocol = packet.Protocol,
                RemoteEndpoint = packet.RemoteEndpoint,
                PayloadHash = payloadHash,
                StartedUtc = now,
                LastActivityUtc = now,
                PacketCount = 1,
                RunId = runId
            };

            db.Tests.Add(test);
            await db.SaveChangesAsync(ct);

            packet.TestId = test.Id;
        }

        db.Packets.Add(packet);
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<PacketRecord>> QueryAsync(PacketQuery query, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);

        IQueryable<PacketRecord> q = db.Packets.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(query.ServiceName))
        {
            q = q.Where(p => p.ServiceName == query.ServiceName);
        }

        if (query.Protocol is { } proto)
        {
            q = q.Where(p => p.Protocol == proto);
        }

        if (query.FromUtc is { } from)
        {
            q = q.Where(p => p.TimestampUtc >= from);
        }

        if (query.ToUtc is { } to)
        {
            q = q.Where(p => p.TimestampUtc <= to);
        }

        if (!string.IsNullOrWhiteSpace(query.RemoteEndpointContains))
        {
            var needle = query.RemoteEndpointContains;
            q = q.Where(p => p.RemoteEndpoint.Contains(needle));
        }

        if (query.RunId is { } runId)
        {
            q = q.Where(p => p.RunId == runId);
        }

        q = q.OrderByDescending(p => p.TimestampUtc);

        // Payload search runs in memory (column is a blob). Over-fetch so the
        // post-filter still has enough rows after the needle eliminates some.
        if (!string.IsNullOrWhiteSpace(query.PayloadContains))
        {
            var fetchLimit = (query.MaxRows ?? 200) * 4;
            var candidates = await q.Take(fetchLimit).ToListAsync(ct);
            var needle = query.PayloadContains;
            var filtered = new List<PacketRecord>();
            foreach (var p in candidates)
            {
                var text = Encoding.UTF8.GetString(p.Payload);
                if (text.Contains(needle, StringComparison.OrdinalIgnoreCase))
                {
                    filtered.Add(p);
                    if (query.MaxRows is { } limit && filtered.Count >= limit)
                        break;
                }
            }

            return filtered;
        }

        if (query.MaxRows is { } max && max > 0)
        {
            q = q.Take(max);
        }

        return await q.ToListAsync(ct);
    }

    public async Task<PacketRecord?> GetByIdAsync(long id, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Packets.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id, ct);
    }

    public async Task AddFailureAsync(FailureRecord failure, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);

        failure.TimestampUtc = failure.TimestampUtc == default ? DateTime.UtcNow : failure.TimestampUtc;

        db.Failures.Add(failure);
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<FailureRecord>> QueryFailuresAsync(FailureQuery query, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);

        IQueryable<FailureRecord> q = db.Failures.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(query.ServiceName))
        {
            q = q.Where(p => p.ServiceName == query.ServiceName);
        }

        if (query.Protocol is { } proto)
        {
            q = q.Where(p => p.Protocol == proto);
        }

        if (query.FromUtc is { } from)
        {
            q = q.Where(p => p.TimestampUtc >= from);
        }

        if (query.ToUtc is { } to)
        {
            q = q.Where(p => p.TimestampUtc <= to);
        }

        if (!string.IsNullOrWhiteSpace(query.RemoteEndpointContains))
        {
            var needle = query.RemoteEndpointContains;
            q = q.Where(p => p.RemoteEndpoint.Contains(needle));
        }

        if (!string.IsNullOrWhiteSpace(query.StageContains))
        {
            var stageNeedle = query.StageContains;
            q = q.Where(p => p.Stage.Contains(stageNeedle));
        }

        if (query.RunId is { } runId)
        {
            q = q.Where(p => p.RunId == runId);
        }

        q = q.OrderByDescending(p => p.TimestampUtc);

        if (query.MaxRows is { } max && max > 0)
        {
            q = q.Take(max);
        }

        return await q.ToListAsync(ct);
    }

    public async Task<FailureRecord?> GetFailureByIdAsync(long id, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Failures.AsNoTracking().FirstOrDefaultAsync(f => f.Id == id, ct);
    }

    public async Task<int> CountPacketsAsync(string serviceName, TransportProtocol protocol, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Packets.CountAsync(p => p.ServiceName == serviceName && p.Protocol == protocol, ct);
    }

    public async Task<int> CountFailuresAsync(string serviceName, TransportProtocol protocol, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Failures.CountAsync(f => f.ServiceName == serviceName && f.Protocol == protocol, ct);
    }

    public async Task ClearAsync(string serviceName, TransportProtocol protocol, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        await db.Packets.Where(p => p.ServiceName == serviceName && p.Protocol == protocol).ExecuteDeleteAsync(ct);
        await db.Tests.Where(t => t.ServiceName == serviceName && t.Protocol == protocol).ExecuteDeleteAsync(ct);
        await db.Failures.Where(f => f.ServiceName == serviceName && f.Protocol == protocol).ExecuteDeleteAsync(ct);
        await db.Handshakes.Where(h => h.ServiceName == serviceName && h.Protocol == protocol).ExecuteDeleteAsync(ct);
    }

    public async Task ClearAllAsync(CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        await db.Packets.ExecuteDeleteAsync(ct);
        await db.Tests.ExecuteDeleteAsync(ct);
        await db.Failures.ExecuteDeleteAsync(ct);
        await db.Handshakes.ExecuteDeleteAsync(ct);
    }

    public async Task<long> CreateRunAsync(RunRecord run, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        if (run.StartedUtc == default)
            run.StartedUtc = DateTime.UtcNow;
        db.Runs.Add(run);
        await db.SaveChangesAsync(ct);
        return run.Id;
    }

    public async Task<RunRecord?> GetRunAsync(long id, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Runs.AsNoTracking().FirstOrDefaultAsync(r => r.Id == id, ct);
    }

    public async Task UpdateRunAsync(RunRecord run, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        db.Runs.Update(run);
        await db.SaveChangesAsync(ct);
    }

    public async Task EndRunAsync(long id, DateTime endedUtc, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        var run = await db.Runs.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (run is null) return;
        run.EndedUtc = endedUtc;
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<RunRecord>> ListRunsAsync(bool openOnly, int? maxRows, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        IQueryable<RunRecord> q = db.Runs.AsNoTracking();
        if (openOnly)
            q = q.Where(r => r.EndedUtc == null);

        q = q.OrderByDescending(r => r.StartedUtc);

        if (maxRows is { } max && max > 0)
            q = q.Take(max);

        return await q.ToListAsync(ct);
    }

    public async Task AddHandshakeAsync(HandshakeRecord handshake, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        if (handshake.StartedUtc == default)
            handshake.StartedUtc = DateTime.UtcNow;
        db.Handshakes.Add(handshake);
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<HandshakeRecord>> QueryHandshakesAsync(HandshakeQuery query, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        IQueryable<HandshakeRecord> q = db.Handshakes.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(query.ServiceName))
            q = q.Where(h => h.ServiceName == query.ServiceName);

        if (query.Protocol is { } proto)
            q = q.Where(h => h.Protocol == proto);

        if (query.FromUtc is { } from)
            q = q.Where(h => h.StartedUtc >= from);

        if (query.ToUtc is { } to)
            q = q.Where(h => h.StartedUtc <= to);

        if (!string.IsNullOrWhiteSpace(query.RemoteEndpointContains))
        {
            var needle = query.RemoteEndpointContains;
            q = q.Where(h => h.RemoteEndpoint.Contains(needle));
        }

        if (!string.IsNullOrWhiteSpace(query.Outcome))
            q = q.Where(h => h.Outcome == query.Outcome);

        if (query.RunId is { } runId)
            q = q.Where(h => h.RunId == runId);

        q = q.OrderByDescending(h => h.StartedUtc);

        if (query.MaxRows is { } max && max > 0)
            q = q.Take(max);

        return await q.ToListAsync(ct);
    }

    public async Task<HandshakeRecord?> GetHandshakeByIdAsync(long id, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Handshakes.AsNoTracking().FirstOrDefaultAsync(h => h.Id == id, ct);
    }

    public async Task<int> CountHandshakesAsync(string serviceName, TransportProtocol protocol, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Handshakes.CountAsync(h => h.ServiceName == serviceName && h.Protocol == protocol, ct);
    }

    public async Task SaveRunEnvironmentAsync(RunEnvironmentRecord environment, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        if (environment.CapturedUtc == default)
            environment.CapturedUtc = DateTime.UtcNow;

        var existing = await db.RunEnvironments.FirstOrDefaultAsync(e => e.RunId == environment.RunId, ct);
        if (existing is null)
            db.RunEnvironments.Add(environment);
        else
            db.Entry(existing).CurrentValues.SetValues(environment);

        await db.SaveChangesAsync(ct);
    }

    public async Task<RunEnvironmentRecord?> GetRunEnvironmentAsync(long runId, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.RunEnvironments.AsNoTracking().FirstOrDefaultAsync(e => e.RunId == runId, ct);
    }

    public async Task<MetaRecord?> GetMetaAsync(string key, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Meta.AsNoTracking().FirstOrDefaultAsync(m => m.Key == key, ct);
    }

    public async Task SetMetaAsync(string key, string? value, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        var existing = await db.Meta.FirstOrDefaultAsync(m => m.Key == key, ct);
        if (existing is null)
        {
            db.Meta.Add(new MetaRecord { Key = key, Value = value, UpdatedUtc = DateTime.UtcNow });
        }
        else
        {
            existing.Value = value;
            existing.UpdatedUtc = DateTime.UtcNow;
        }
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<MetaRecord>> ListMetaAsync(CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.Meta.AsNoTracking().OrderBy(m => m.Key).ToListAsync(ct);
    }

    public async Task ReplaceRunSummaryAsync(long runId, IReadOnlyList<RunSummaryRecord> summaries, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);

        // One transaction over delete + reinsert: a crash between them must not
        // leave the run with zero summary rows.
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        try
        {
            await db.RunSummaries.Where(s => s.RunId == runId).ExecuteDeleteAsync(ct);

            if (summaries.Count > 0)
            {
                var nowUtc = DateTime.UtcNow;
                foreach (var s in summaries)
                {
                    s.RunId = runId;
                    if (s.ComputedUtc == default) s.ComputedUtc = nowUtc;
                    db.RunSummaries.Add(s);
                }
                await db.SaveChangesAsync(ct);
            }

            await tx.CommitAsync(ct);
        }
        catch
        {
            await tx.RollbackAsync(CancellationToken.None);
            throw;
        }
    }

    public async Task<IReadOnlyList<RunSummaryRecord>> GetRunSummaryAsync(long runId, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        return await db.RunSummaries.AsNoTracking()
            .Where(s => s.RunId == runId)
            .OrderBy(s => s.Protocol)
            .ToListAsync(ct);
    }

    public async Task AddProbeSendAsync(ProbeSendRecord probe, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        if (probe.SentUtc == default) probe.SentUtc = DateTime.UtcNow;
        db.ProbeSends.Add(probe);
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<ProbeSendRecord>> ListProbeSendsAsync(long runId, int? maxRows, CancellationToken ct)
    {
        await using var db = await _contextFactory.CreateDbContextAsync(ct);
        IQueryable<ProbeSendRecord> q = db.ProbeSends.AsNoTracking()
            .Where(p => p.RunId == runId)
            .OrderBy(p => p.SentUtc);

        if (maxRows is { } max && max > 0)
            q = q.Take(max);

        return await q.ToListAsync(ct);
    }

    private static string ComputePayloadHash(byte[] payload)
    {
        if (payload is null or { Length: 0 })
            return string.Empty;

        return Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
    }
}
