using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Storage;

namespace IoTTestServices.Tests.Fakes;

/// <summary>
/// Minimal IPacketStore stub for resolver tests. Only <see cref="ListRunsAsync"/>
/// is meaningful; everything else throws because the resolver should never call it.
/// </summary>
internal sealed class FakePacketStoreForResolver : IPacketStore
{
    private readonly List<RunRecord> _runs;
    public int ListCalls { get; private set; }

    public FakePacketStoreForResolver(IEnumerable<RunRecord> runs) => _runs = runs.ToList();

    public Task<IReadOnlyList<RunRecord>> ListRunsAsync(bool openOnly, int? maxRows, CancellationToken ct)
    {
        ListCalls++;
        IEnumerable<RunRecord> q = _runs;
        if (openOnly) q = q.Where(r => r.EndedUtc is null);
        // mirror EfCorePacketStore's ordering so tests catch direction bugs
        q = q.OrderByDescending(r => r.StartedUtc);
        if (maxRows is { } m && m > 0) q = q.Take(m);
        return Task.FromResult<IReadOnlyList<RunRecord>>(q.ToList());
    }

    public Task AddAsync(PacketRecord packet, CancellationToken ct) => throw new NotImplementedException();
    public Task<IReadOnlyList<PacketRecord>> QueryAsync(PacketQuery query, CancellationToken ct) => throw new NotImplementedException();
    public Task<PacketRecord?> GetByIdAsync(long id, CancellationToken ct) => throw new NotImplementedException();
    public Task AddFailureAsync(FailureRecord failure, CancellationToken ct) => throw new NotImplementedException();
    public Task<IReadOnlyList<FailureRecord>> QueryFailuresAsync(FailureQuery query, CancellationToken ct) => throw new NotImplementedException();
    public Task<FailureRecord?> GetFailureByIdAsync(long id, CancellationToken ct) => throw new NotImplementedException();
    public Task<int> CountPacketsAsync(string serviceName, TransportProtocol protocol, CancellationToken ct) => throw new NotImplementedException();
    public Task<int> CountFailuresAsync(string serviceName, TransportProtocol protocol, CancellationToken ct) => throw new NotImplementedException();
    public Task ClearAsync(string serviceName, TransportProtocol protocol, CancellationToken ct) => throw new NotImplementedException();
    public Task ClearAllAsync(CancellationToken ct) => throw new NotImplementedException();
    public Task<long> CreateRunAsync(RunRecord run, CancellationToken ct) => throw new NotImplementedException();
    public Task<RunRecord?> GetRunAsync(long id, CancellationToken ct) => throw new NotImplementedException();
    public Task UpdateRunAsync(RunRecord run, CancellationToken ct) => throw new NotImplementedException();
    public Task EndRunAsync(long id, DateTime endedUtc, CancellationToken ct) => throw new NotImplementedException();
    public Task AddHandshakeAsync(HandshakeRecord handshake, CancellationToken ct) => throw new NotImplementedException();
    public Task<IReadOnlyList<HandshakeRecord>> QueryHandshakesAsync(HandshakeQuery query, CancellationToken ct) => throw new NotImplementedException();
    public Task<HandshakeRecord?> GetHandshakeByIdAsync(long id, CancellationToken ct) => throw new NotImplementedException();
    public Task<int> CountHandshakesAsync(string serviceName, TransportProtocol protocol, CancellationToken ct) => throw new NotImplementedException();
    public Task SaveRunEnvironmentAsync(RunEnvironmentRecord environment, CancellationToken ct) => throw new NotImplementedException();
    public Task<RunEnvironmentRecord?> GetRunEnvironmentAsync(long runId, CancellationToken ct) => throw new NotImplementedException();
    public Task<MetaRecord?> GetMetaAsync(string key, CancellationToken ct) => throw new NotImplementedException();
    public Task SetMetaAsync(string key, string? value, CancellationToken ct) => throw new NotImplementedException();
    public Task<IReadOnlyList<MetaRecord>> ListMetaAsync(CancellationToken ct) => throw new NotImplementedException();
    public Task ReplaceRunSummaryAsync(long runId, IReadOnlyList<RunSummaryRecord> summaries, CancellationToken ct) => throw new NotImplementedException();
    public Task<IReadOnlyList<RunSummaryRecord>> GetRunSummaryAsync(long runId, CancellationToken ct) => throw new NotImplementedException();
    public Task AddProbeSendAsync(ProbeSendRecord probe, CancellationToken ct) => throw new NotImplementedException();
    public Task<IReadOnlyList<ProbeSendRecord>> ListProbeSendsAsync(long runId, int? maxRows, CancellationToken ct) => throw new NotImplementedException();
}
