using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Core.Storage;

namespace IoTTestServices.Runs;

/// <summary>
/// REST endpoints under <c>/runs</c> for creating, listing, updating, and ending
/// experiment <see cref="RunRecord"/>s. Mutating endpoints invalidate the
/// <see cref="IRunResolver"/> cache so subsequent packet ingestion sees new state.
/// </summary>
public static class RunsEndpoints
{
    public static IEndpointRouteBuilder MapRunsApi(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/runs");

        group.MapGet("", async (HttpContext ctx, IPacketStore store, CancellationToken ct) =>
        {
            var openOnly = ParseBool(ctx.Request.Query["open"]);
            var max = ParseInt(ctx.Request.Query["max"]) ?? 200;
            var runs = await store.ListRunsAsync(openOnly, max, ct);
            return Results.Json(runs);
        });

        group.MapPost("", async (
            RunCreateRequest body,
            IPacketStore store,
            IRunResolver resolver,
            IRunEnvironmentCapturer capturer,
            CancellationToken ct) =>
        {
            var run = new RunRecord
            {
                Label = NullIfEmpty(body.Label),
                StartedUtc = DateTime.UtcNow,
                ModemModel = NullIfEmpty(body.ModemModel),
                ModemFirmware = NullIfEmpty(body.ModemFirmware),
                Imei = NullIfEmpty(body.Imei),
                Iccid = NullIfEmpty(body.Iccid),
                OperatorMcc = NullIfEmpty(body.OperatorMcc),
                OperatorMnc = NullIfEmpty(body.OperatorMnc),
                Apn = NullIfEmpty(body.Apn),
                Rat = NullIfEmpty(body.Rat),
                SimLabel = NullIfEmpty(body.SimLabel),
                VpnEndpoint = NullIfEmpty(body.VpnEndpoint),
                ServerBuildSha = NullIfEmpty(body.ServerBuildSha),
                SchemaVersion = NullIfEmpty(body.SchemaVersion),
                ClientBindRemote = NullIfEmpty(body.ClientBindRemote),
                ClientBindRemoteIp = NullIfEmpty(body.ClientBindRemoteIp),
                NotesJson = NullIfEmpty(body.NotesJson)
            };

            var id = await store.CreateRunAsync(run, ct);
            resolver.Invalidate();

            // auto-capture environment so the caller doesn't need to know what to record
            var env = capturer.Capture(id);
            await store.SaveRunEnvironmentAsync(env, ct);

            return Results.Created($"/runs/{id}", new { run, environment = env });
        });

        group.MapGet("/{id:long}", async (long id, IPacketStore store, CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null) return Results.NotFound();
            var env = await store.GetRunEnvironmentAsync(id, ct);
            return Results.Json(new { run, environment = env });
        });

        group.MapPatch("/{id:long}", async (long id, RunUpdateRequest body, IPacketStore store, IRunResolver resolver, CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null) return Results.NotFound();

            if (body.Label is not null) run.Label = NullIfEmpty(body.Label);
            if (body.ModemModel is not null) run.ModemModel = NullIfEmpty(body.ModemModel);
            if (body.ModemFirmware is not null) run.ModemFirmware = NullIfEmpty(body.ModemFirmware);
            if (body.Imei is not null) run.Imei = NullIfEmpty(body.Imei);
            if (body.Iccid is not null) run.Iccid = NullIfEmpty(body.Iccid);
            if (body.OperatorMcc is not null) run.OperatorMcc = NullIfEmpty(body.OperatorMcc);
            if (body.OperatorMnc is not null) run.OperatorMnc = NullIfEmpty(body.OperatorMnc);
            if (body.Apn is not null) run.Apn = NullIfEmpty(body.Apn);
            if (body.Rat is not null) run.Rat = NullIfEmpty(body.Rat);
            if (body.SimLabel is not null) run.SimLabel = NullIfEmpty(body.SimLabel);
            if (body.VpnEndpoint is not null) run.VpnEndpoint = NullIfEmpty(body.VpnEndpoint);
            if (body.ServerBuildSha is not null) run.ServerBuildSha = NullIfEmpty(body.ServerBuildSha);
            if (body.SchemaVersion is not null) run.SchemaVersion = NullIfEmpty(body.SchemaVersion);
            if (body.ClientBindRemote is not null) run.ClientBindRemote = NullIfEmpty(body.ClientBindRemote);
            if (body.ClientBindRemoteIp is not null) run.ClientBindRemoteIp = NullIfEmpty(body.ClientBindRemoteIp);
            if (body.NotesJson is not null) run.NotesJson = NullIfEmpty(body.NotesJson);

            await store.UpdateRunAsync(run, ct);
            resolver.Invalidate();
            return Results.Json(run);
        });

        group.MapPost("/{id:long}/end", async (long id, IPacketStore store, IRunResolver resolver, CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null) return Results.NotFound();

            // Idempotency: a second close must not move EndedUtc, must not
            // recompute the summary, and must not look like a fresh close to a
            // confused operator. Return the existing summary with alreadyEnded=true.
            if (run.EndedUtc is { } endedUtc)
            {
                var existingSummary = await store.GetRunSummaryAsync(id, ct);
                return Results.Ok(new { id, ended = true, alreadyEnded = true, endedUtc, summary = existingSummary });
            }

            await store.EndRunAsync(id, DateTime.UtcNow, ct);
            resolver.Invalidate();

            var summary = await RunSummaryCalculator.ComputeAsync(store, id, ct);
            await store.ReplaceRunSummaryAsync(id, summary, ct);

            return Results.Ok(new { id, ended = true, alreadyEnded = false, summary });
        });

        group.MapGet("/{id:long}/summary", async (long id, IPacketStore store, CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null) return Results.NotFound();
            var rows = await store.GetRunSummaryAsync(id, ct);
            return Results.Json(new { run_id = id, rows });
        });

        group.MapPost("/{id:long}/recompute-summary", async (long id, IPacketStore store, CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null) return Results.NotFound();
            var summary = await RunSummaryCalculator.ComputeAsync(store, id, ct);
            await store.ReplaceRunSummaryAsync(id, summary, ct);
            return Results.Ok(new { id, recomputed = true, summary });
        });

        // Server-initiated probe batch. Schedules a fire-and-forget UDP sender;
        // per-send rows land in probe_sends and reply correlation uses the
        // existing UdpEchoService + payload framing.
        group.MapPost("/{id:long}/probe", async (
            long id,
            ProbeRequest body,
            IPacketStore store,
            IProbeService probes,
            IHostApplicationLifetime lifetime,
            CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null) return Results.NotFound();

            // Probes against a closed run would produce probe_sends rows that
            // the frozen run summary does not represent, silently contaminating
            // cross-modem comparisons.
            if (run.EndedUtc is not null)
                return Results.BadRequest(new
                {
                    error = "Run is already ended; reopen with a new run before probing.",
                    endedUtc = run.EndedUtc
                });

            if (!string.Equals(body.Protocol, "udp", StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest(new { error = "Only protocol=\"udp\" is supported in this build." });

            try
            {
                var batchId = probes.StartUdp(id, body, lifetime.ApplicationStopping);
                return Results.Accepted($"/runs/{id}/probes",
                    new { batch_id = batchId, run_id = id, queued = body.Count, target = body.Target });
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        group.MapGet("/{id:long}/probes", async (long id, HttpContext ctx, IPacketStore store, CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null) return Results.NotFound();

            var max = int.TryParse(ctx.Request.Query["max"].FirstOrDefault(), out var m) ? m : 1000;
            var rows = await store.ListProbeSendsAsync(id, max, ct);
            return Results.Json(new { run_id = id, rows });
        });

        // Self-describing JSON dataset for one run; preserves types that per-protocol
        // CSV cannot (ns timestamps, BLOB payloads). Streamed through Utf8JsonWriter
        // so only one row is buffered at a time during emit. Source rows still load
        // as a list (storage doesn't expose IAsyncEnumerable yet).
        group.MapGet("/{id:long}/export.json", async (
            long id,
            IPacketStore store,
            HttpContext ctx,
            CancellationToken ct) =>
        {
            var run = await store.GetRunAsync(id, ct);
            if (run is null)
            {
                ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            var env = await store.GetRunEnvironmentAsync(id, ct);
            var schemaVersionMeta = await store.GetMetaAsync(MetaKeys.SchemaVersion, ct);
            var summary = await store.GetRunSummaryAsync(id, ct);
            var probes = await store.ListProbeSendsAsync(id, maxRows: 100_000, ct);
            var packets = await store.QueryAsync(new PacketQuery { RunId = id, MaxRows = 100_000 }, ct);
            var failures = await store.QueryFailuresAsync(new FailureQuery { RunId = id, MaxRows = 100_000 }, ct);
            var handshakes = await store.QueryHandshakesAsync(new HandshakeQuery { RunId = id, MaxRows = 100_000 }, ct);

            ctx.Response.ContentType = "application/json; charset=utf-8";
            ctx.Response.Headers.ContentDisposition = $"attachment; filename=run_{id}_export.json";

            await using var writer = new System.Text.Json.Utf8JsonWriter(
                ctx.Response.Body,
                new System.Text.Json.JsonWriterOptions { Indented = false });

            writer.WriteStartObject();
            writer.WriteString("schema_version", schemaVersionMeta?.Value ?? Program.CurrentSchemaVersion.ToString());
            writer.WriteString("exported_utc", DateTime.UtcNow);

            writer.WritePropertyName("run");
            System.Text.Json.JsonSerializer.Serialize(writer, run);

            writer.WritePropertyName("environment");
            System.Text.Json.JsonSerializer.Serialize(writer, env);

            writer.WritePropertyName("summary");
            System.Text.Json.JsonSerializer.Serialize(writer, summary);

            writer.WritePropertyName("probe_sends");
            System.Text.Json.JsonSerializer.Serialize(writer, probes);

            writer.WritePropertyName("handshakes");
            System.Text.Json.JsonSerializer.Serialize(writer, handshakes);

            writer.WritePropertyName("packets");
            writer.WriteStartArray();
            foreach (var p in packets)
            {
                writer.WriteStartObject();
                writer.WriteNumber("id", p.Id);
                writer.WriteString("timestamp_utc", p.TimestampUtc);
                writer.WriteString("service", p.ServiceName);
                writer.WriteString("protocol", p.Protocol.ToString());
                writer.WriteString("local_endpoint", p.LocalEndpoint);
                writer.WriteString("remote_endpoint", p.RemoteEndpoint);
                writer.WriteNumber("payload_length", p.PayloadLength);
                writer.WriteBase64String("payload_base64", p.Payload);
                if (p.ApproximateRttMs is { } rtt) writer.WriteNumber("approx_rtt_ms", rtt); else writer.WriteNull("approx_rtt_ms");
                if (p.ServiceHandleNs is { } sh)  writer.WriteNumber("service_handle_ns", sh); else writer.WriteNull("service_handle_ns");
                if (p.RecvMonotonicNs is { } rm)  writer.WriteNumber("recv_monotonic_ns", rm); else writer.WriteNull("recv_monotonic_ns");
                if (p.ClientSeq is { } cs)        writer.WriteNumber("client_seq", cs);        else writer.WriteNull("client_seq");
                if (p.ClientSentUnixNs is { } cn) writer.WriteNumber("client_sent_unix_ns", cn); else writer.WriteNull("client_sent_unix_ns");
                if (p.TestId is { } ti)           writer.WriteNumber("test_id", ti);           else writer.WriteNull("test_id");
                if (p.RunId is { } ri)            writer.WriteNumber("run_id", ri);            else writer.WriteNull("run_id");
                writer.WriteEndObject();

                // periodic flush bounds in-flight buffer for very large runs
                if ((p.Id & 0x3FF) == 0)
                    await writer.FlushAsync(ct);
            }
            writer.WriteEndArray();

            writer.WritePropertyName("failures");
            writer.WriteStartArray();
            foreach (var f in failures)
            {
                writer.WriteStartObject();
                writer.WriteNumber("id", f.Id);
                writer.WriteString("timestamp_utc", f.TimestampUtc);
                writer.WriteString("service", f.ServiceName);
                writer.WriteString("protocol", f.Protocol.ToString());
                writer.WriteString("remote_endpoint", f.RemoteEndpoint);
                writer.WriteString("stage", f.Stage);
                writer.WriteString("error", f.Error);
                if (f.ExceptionType is null) writer.WriteNull("exception_type"); else writer.WriteString("exception_type", f.ExceptionType);
                if (f.InnerExceptionType is null) writer.WriteNull("inner_exception_type"); else writer.WriteString("inner_exception_type", f.InnerExceptionType);
                if (f.Detail is null) writer.WriteNull("detail"); else writer.WriteString("detail", f.Detail);
                if (f.RunId is { } ri) writer.WriteNumber("run_id", ri); else writer.WriteNull("run_id");
                writer.WriteEndObject();
            }
            writer.WriteEndArray();

            writer.WriteEndObject();
            await writer.FlushAsync(ct);
        });

        return endpoints;
    }

    private static string? NullIfEmpty(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool ParseBool(string? value) =>
        bool.TryParse(value, out var b) && b;

    private static int? ParseInt(string? value) =>
        int.TryParse(value, out var i) ? i : null;
}

/// <summary>JSON body for <c>POST /runs</c>.</summary>
public sealed class RunCreateRequest
{
    public string? Label { get; set; }
    public string? ModemModel { get; set; }
    public string? ModemFirmware { get; set; }
    public string? Imei { get; set; }
    public string? Iccid { get; set; }
    public string? OperatorMcc { get; set; }
    public string? OperatorMnc { get; set; }
    public string? Apn { get; set; }
    public string? Rat { get; set; }
    public string? SimLabel { get; set; }
    public string? VpnEndpoint { get; set; }
    public string? ServerBuildSha { get; set; }
    public string? SchemaVersion { get; set; }
    public string? ClientBindRemote { get; set; }
    public string? ClientBindRemoteIp { get; set; }
    public string? NotesJson { get; set; }
}

/// <summary>
/// JSON body for <c>PATCH /runs/{id}</c>. Only non-null fields are applied;
/// empty string clears a value.
/// </summary>
public sealed class RunUpdateRequest
{
    public string? Label { get; set; }
    public string? ModemModel { get; set; }
    public string? ModemFirmware { get; set; }
    public string? Imei { get; set; }
    public string? Iccid { get; set; }
    public string? OperatorMcc { get; set; }
    public string? OperatorMnc { get; set; }
    public string? Apn { get; set; }
    public string? Rat { get; set; }
    public string? SimLabel { get; set; }
    public string? VpnEndpoint { get; set; }
    public string? ServerBuildSha { get; set; }
    public string? SchemaVersion { get; set; }
    public string? ClientBindRemote { get; set; }
    public string? ClientBindRemoteIp { get; set; }
    public string? NotesJson { get; set; }
}
