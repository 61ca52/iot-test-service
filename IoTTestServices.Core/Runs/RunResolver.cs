using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Storage;

namespace IoTTestServices.Core.Runs;

/// <summary>
/// Default <see cref="IRunResolver"/>. Holds a TTL-cached snapshot of open runs so
/// per-packet lookups stay off SQLite.
/// </summary>
public sealed class RunResolver : IRunResolver
{
    private static readonly TimeSpan SnapshotTtl = TimeSpan.FromMilliseconds(500);

    private readonly IPacketStore _store;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);

    private IReadOnlyList<RunRecord> _snapshot = Array.Empty<RunRecord>();
    private DateTime _fetchedAtUtc = DateTime.MinValue;

    public RunResolver(IPacketStore store)
    {
        _store = store;
    }

    public async Task<long?> ResolveAsync(string remoteEndpoint, CancellationToken ct)
    {
        var snap = await GetSnapshotAsync(ct);
        return MatchByEndpoint(snap, remoteEndpoint);
    }

    public async Task<long?> ResolveExplicitAsync(long? explicitRunId, string remoteEndpoint, CancellationToken ct)
    {
        var snap = await GetSnapshotAsync(ct);

        if (explicitRunId is { } id && snap.Any(r => r.Id == id))
            return id;

        return MatchByEndpoint(snap, remoteEndpoint);
    }

    public void Invalidate()
    {
        _fetchedAtUtc = DateTime.MinValue;
    }

    private static long? MatchByEndpoint(IReadOnlyList<RunRecord> snapshot, string remoteEndpoint)
    {
        if (snapshot.Count == 0 || string.IsNullOrEmpty(remoteEndpoint))
            return null;

        // Snapshot is StartedUtc DESC. Newest binding wins when two open runs
        // target the same endpoint. Exact ip:port beats IP-only.
        for (var i = 0; i < snapshot.Count; i++)
        {
            var r = snapshot[i];
            if (!string.IsNullOrEmpty(r.ClientBindRemote) &&
                string.Equals(r.ClientBindRemote, remoteEndpoint, StringComparison.OrdinalIgnoreCase))
            {
                return r.Id;
            }
        }

        var ip = ExtractIp(remoteEndpoint);
        if (ip is null)
            return null;

        for (var i = 0; i < snapshot.Count; i++)
        {
            var r = snapshot[i];
            if (!string.IsNullOrEmpty(r.ClientBindRemoteIp) &&
                string.Equals(r.ClientBindRemoteIp, ip, StringComparison.OrdinalIgnoreCase))
            {
                return r.Id;
            }
        }

        return null;
    }

    // Strips trailing ":port" from "ip:port" or "[ipv6]:port".
    private static string? ExtractIp(string endpoint)
    {
        if (string.IsNullOrEmpty(endpoint))
            return null;

        if (endpoint.StartsWith('['))
        {
            var close = endpoint.IndexOf(']');
            return close > 0 ? endpoint[1..close] : null;
        }

        var lastColon = endpoint.LastIndexOf(':');
        return lastColon > 0 ? endpoint[..lastColon] : endpoint;
    }

    private async Task<IReadOnlyList<RunRecord>> GetSnapshotAsync(CancellationToken ct)
    {
        if (DateTime.UtcNow - _fetchedAtUtc < SnapshotTtl)
            return _snapshot;

        await _refreshLock.WaitAsync(ct);
        try
        {
            if (DateTime.UtcNow - _fetchedAtUtc < SnapshotTtl)
                return _snapshot;

            _snapshot = await _store.ListRunsAsync(openOnly: true, maxRows: 64, ct);
            _fetchedAtUtc = DateTime.UtcNow;
            return _snapshot;
        }
        finally
        {
            _refreshLock.Release();
        }
    }
}
