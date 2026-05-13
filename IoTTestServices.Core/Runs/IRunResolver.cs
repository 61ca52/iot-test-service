namespace IoTTestServices.Core.Runs;

/// <summary>
/// Resolves the active <see cref="Packets.RunRecord"/> for an incoming packet, either
/// from an explicit run id (header) or by matching the remote endpoint against the
/// bind values of open runs.
/// </summary>
public interface IRunResolver
{
    /// <summary>Resolves a run id from <paramref name="remoteEndpoint"/>. Null when nothing matches.</summary>
    Task<long?> ResolveAsync(string remoteEndpoint, CancellationToken ct);

    /// <summary>
    /// Same as <see cref="ResolveAsync"/> but <paramref name="explicitRunId"/> wins
    /// when it points at an existing open run.
    /// </summary>
    Task<long?> ResolveExplicitAsync(long? explicitRunId, string remoteEndpoint, CancellationToken ct);

    /// <summary>
    /// Drops the cached open-runs snapshot. The runs API calls this after every
    /// create / update / end so subsequent lookups see the new state.
    /// </summary>
    void Invalidate();
}
