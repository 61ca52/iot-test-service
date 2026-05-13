using IoTTestServices.Core.Packets;

namespace IoTTestServices.Core.Storage;

/// <summary>Persistence and query surface for packet, failure, handshake, run and meta records.</summary>
public interface IPacketStore
{
    Task AddAsync(PacketRecord packet, CancellationToken ct);
    Task<IReadOnlyList<PacketRecord>> QueryAsync(PacketQuery query, CancellationToken ct);
    Task<PacketRecord?> GetByIdAsync(long id, CancellationToken ct);

    Task AddFailureAsync(FailureRecord failure, CancellationToken ct);
    Task<IReadOnlyList<FailureRecord>> QueryFailuresAsync(FailureQuery query, CancellationToken ct);
    Task<FailureRecord?> GetFailureByIdAsync(long id, CancellationToken ct);

    Task<int> CountPacketsAsync(string serviceName, TransportProtocol protocol, CancellationToken ct);
    Task<int> CountFailuresAsync(string serviceName, TransportProtocol protocol, CancellationToken ct);

    Task ClearAsync(string serviceName, TransportProtocol protocol, CancellationToken ct);
    Task ClearAllAsync(CancellationToken ct);

    // Run lifecycle

    Task<long> CreateRunAsync(RunRecord run, CancellationToken ct);
    Task<RunRecord?> GetRunAsync(long id, CancellationToken ct);
    Task UpdateRunAsync(RunRecord run, CancellationToken ct);
    Task EndRunAsync(long id, DateTime endedUtc, CancellationToken ct);

    /// <summary>Newest first; when <paramref name="openOnly"/>, only runs with <c>EndedUtc IS NULL</c>.</summary>
    Task<IReadOnlyList<RunRecord>> ListRunsAsync(bool openOnly, int? maxRows, CancellationToken ct);

    // Handshakes

    Task AddHandshakeAsync(HandshakeRecord handshake, CancellationToken ct);
    Task<IReadOnlyList<HandshakeRecord>> QueryHandshakesAsync(HandshakeQuery query, CancellationToken ct);
    Task<HandshakeRecord?> GetHandshakeByIdAsync(long id, CancellationToken ct);
    Task<int> CountHandshakesAsync(string serviceName, TransportProtocol protocol, CancellationToken ct);

    // Environment + meta

    Task SaveRunEnvironmentAsync(RunEnvironmentRecord environment, CancellationToken ct);
    Task<RunEnvironmentRecord?> GetRunEnvironmentAsync(long runId, CancellationToken ct);

    Task<MetaRecord?> GetMetaAsync(string key, CancellationToken ct);
    Task SetMetaAsync(string key, string? value, CancellationToken ct);
    Task<IReadOnlyList<MetaRecord>> ListMetaAsync(CancellationToken ct);

    // Run summaries

    /// <summary>
    /// Replaces every existing summary row for <paramref name="runId"/> with the
    /// supplied set, in one transaction so partial failures cannot leave stale rows.
    /// </summary>
    Task ReplaceRunSummaryAsync(long runId, IReadOnlyList<RunSummaryRecord> summaries, CancellationToken ct);
    Task<IReadOnlyList<RunSummaryRecord>> GetRunSummaryAsync(long runId, CancellationToken ct);

    // Probe sends

    Task AddProbeSendAsync(ProbeSendRecord probe, CancellationToken ct);
    Task<IReadOnlyList<ProbeSendRecord>> ListProbeSendsAsync(long runId, int? maxRows, CancellationToken ct);
}
