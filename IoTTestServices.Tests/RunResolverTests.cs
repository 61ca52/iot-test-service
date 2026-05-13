using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Tests.Fakes;

namespace IoTTestServices.Tests;

/// <summary>
/// Pins resolver behaviour from the audit. The flagship test
/// <c>NewerOpenRunWinsForSameBinding</c> would have failed against the pre-fix
/// loop, which iterated <c>snapshot.Count - 1</c> down to 0 and so matched the
/// OLDEST run instead of the newest.
/// </summary>
public sealed class RunResolverTests
{
    private static RunRecord OpenRun(long id, DateTime startedUtc, string? bindIp = null, string? bindRemote = null) =>
        new()
        {
            Id = id,
            StartedUtc = startedUtc,
            ClientBindRemote = bindRemote,
            ClientBindRemoteIp = bindIp,
        };

    private static RunRecord ClosedRun(long id, DateTime startedUtc, DateTime endedUtc, string? bindIp = null) =>
        new()
        {
            Id = id,
            StartedUtc = startedUtc,
            EndedUtc = endedUtc,
            ClientBindRemoteIp = bindIp,
        };

    [Fact]
    public async Task Newer_open_run_wins_for_same_ip_binding()
    {
        // Two open runs targeting the same modem IP; the newer one should win.
        var older = OpenRun(1, DateTime.UtcNow.AddMinutes(-30), bindIp: "10.8.0.42");
        var newer = OpenRun(2, DateTime.UtcNow.AddMinutes(-1),  bindIp: "10.8.0.42");
        var resolver = new RunResolver(new FakePacketStoreForResolver(new[] { older, newer }));

        var resolved = await resolver.ResolveAsync("10.8.0.42:5001", CancellationToken.None);

        Assert.Equal(2, resolved);
    }

    [Fact]
    public async Task Closed_runs_are_ignored_even_when_their_binding_matches()
    {
        var closed = ClosedRun(1, DateTime.UtcNow.AddHours(-2), DateTime.UtcNow.AddMinutes(-30), bindIp: "10.8.0.42");
        var open   = OpenRun(2,   DateTime.UtcNow.AddMinutes(-5),                                bindIp: "10.8.0.99");
        var resolver = new RunResolver(new FakePacketStoreForResolver(new[] { closed, open }));

        var resolved = await resolver.ResolveAsync("10.8.0.42:5001", CancellationToken.None);
        Assert.Null(resolved); // closed run does not match; open run binds a different IP
    }

    [Fact]
    public async Task Exact_endpoint_binding_wins_over_ip_only_binding()
    {
        var ipOnly = OpenRun(1, DateTime.UtcNow.AddMinutes(-10), bindIp: "10.8.0.42");
        var exact  = OpenRun(2, DateTime.UtcNow.AddMinutes(-5),  bindRemote: "10.8.0.42:5001");
        var resolver = new RunResolver(new FakePacketStoreForResolver(new[] { ipOnly, exact }));

        var resolved = await resolver.ResolveAsync("10.8.0.42:5001", CancellationToken.None);
        Assert.Equal(2, resolved);
    }

    [Fact]
    public async Task Explicit_run_id_wins_when_run_is_open()
    {
        var open = OpenRun(7, DateTime.UtcNow.AddMinutes(-5));
        var resolver = new RunResolver(new FakePacketStoreForResolver(new[] { open }));

        // No binding at all on the open run, but caller supplies the explicit id
        // (e.g., HTTP X-IoT-Run-Id header). Should win.
        var resolved = await resolver.ResolveExplicitAsync(7, "203.0.113.5:80", CancellationToken.None);
        Assert.Equal(7, resolved);
    }

    [Fact]
    public async Task Explicit_run_id_for_closed_run_falls_through_to_endpoint_match()
    {
        var closed   = ClosedRun(1, DateTime.UtcNow.AddHours(-1), DateTime.UtcNow.AddMinutes(-30));
        var openBind = OpenRun(2,   DateTime.UtcNow.AddMinutes(-1), bindIp: "10.8.0.42");
        var resolver = new RunResolver(new FakePacketStoreForResolver(new[] { closed, openBind }));

        // X-IoT-Run-Id pointed at a closed run; resolver should not honor it,
        // and should fall back to the open binding.
        var resolved = await resolver.ResolveExplicitAsync(1, "10.8.0.42:5001", CancellationToken.None);
        Assert.Equal(2, resolved);
    }

    [Fact]
    public async Task Repeated_calls_within_ttl_share_one_db_lookup()
    {
        var fake = new FakePacketStoreForResolver(new[] { OpenRun(1, DateTime.UtcNow, bindIp: "10.8.0.42") });
        var resolver = new RunResolver(fake);

        for (var i = 0; i < 50; i++)
            await resolver.ResolveAsync("10.8.0.42:5001", CancellationToken.None);

        // The cache TTL is 500ms; the loop is microseconds. Exactly one fetch.
        Assert.Equal(1, fake.ListCalls);
    }

    [Fact]
    public async Task Invalidate_forces_next_call_to_refresh()
    {
        var fake = new FakePacketStoreForResolver(new[] { OpenRun(1, DateTime.UtcNow, bindIp: "10.8.0.42") });
        var resolver = new RunResolver(fake);

        await resolver.ResolveAsync("10.8.0.42:5001", CancellationToken.None);
        Assert.Equal(1, fake.ListCalls);

        resolver.Invalidate();
        await resolver.ResolveAsync("10.8.0.42:5001", CancellationToken.None);
        Assert.Equal(2, fake.ListCalls);
    }

    [Fact]
    public async Task IPv6_endpoint_in_brackets_extracts_address_for_ip_only_match()
    {
        var run = OpenRun(1, DateTime.UtcNow, bindIp: "2001:db8::1");
        var resolver = new RunResolver(new FakePacketStoreForResolver(new[] { run }));

        var resolved = await resolver.ResolveAsync("[2001:db8::1]:5001", CancellationToken.None);
        Assert.Equal(1, resolved);
    }
}
