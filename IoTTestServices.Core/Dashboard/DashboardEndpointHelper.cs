using System.Text;
using IoTTestServices.Core.Export;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace IoTTestServices.Core.Dashboard;

/// <summary>
/// Maps the standard dashboard endpoints (dashboard, export, packet/failure detail,
/// clear) for one echo or mirror service.
/// </summary>
public static class DashboardEndpointHelper
{
    /// <summary>Override hook used by HTTP/HTTPS to append a response preview.</summary>
    public delegate string? CustomPacketDetailRenderer(DashboardConfig cfg, PacketRecord packet);

    public static IEndpointRouteBuilder MapServiceDashboard(
        this IEndpointRouteBuilder endpoints,
        DashboardConfig cfg,
        CustomPacketDetailRenderer? customPacketDetail = null)
    {
        var group = endpoints.MapGroup("/" + cfg.RoutePrefix);

        group.MapGet("/dashboard", async (HttpContext ctx, IPacketStore store, CancellationToken ct) =>
        {
            var req = ctx.Request;
            string? Q(string name) => req.Query[name].FirstOrDefault();

            var qFrom = Q("from");
            var qTo = Q("to");
            var qRemote = Q("remote");
            var qStage = Q("stage");
            var qPayload = Q("payload");
            var qRun = Q("run");

            var packetQuery = DashboardRenderer.BuildPacketQuery(qFrom, qTo, qRemote, qPayload, qRun, cfg.ServiceName, cfg.Protocol);
            var failureQuery = DashboardRenderer.BuildFailureQuery(qFrom, qTo, qRemote, qStage, qRun, cfg.ServiceName, cfg.Protocol);

            var packets = await store.QueryAsync(packetQuery, ct);
            var failures = await store.QueryFailuresAsync(failureQuery, ct);
            var totalPackets = await store.CountPacketsAsync(cfg.ServiceName, cfg.Protocol, ct);
            var totalFailures = await store.CountFailuresAsync(cfg.ServiceName, cfg.Protocol, ct);

            IReadOnlyList<HandshakeRecord> handshakes = Array.Empty<HandshakeRecord>();
            var totalHandshakes = 0;
            if (cfg.IncludesHandshakes)
            {
                var hsQuery = DashboardRenderer.BuildHandshakeQuery(qFrom, qTo, qRemote, qRun, cfg.ServiceName, cfg.Protocol);
                handshakes = await store.QueryHandshakesAsync(hsQuery, ct);
                totalHandshakes = await store.CountHandshakesAsync(cfg.ServiceName, cfg.Protocol, ct);
            }

            var html = DashboardRenderer.RenderDashboard(
                cfg, packets, failures, handshakes,
                totalPackets, totalFailures, totalHandshakes,
                qFrom ?? "", qTo ?? "", qRemote ?? "", qStage ?? "", qPayload ?? "", qRun ?? "",
                req.QueryString.Value ?? "");

            return Results.Content(html, "text/html", Encoding.UTF8);
        });

        group.MapGet("/export", async (HttpContext ctx, IPacketStore store, CancellationToken ct) =>
        {
            var req = ctx.Request;
            string? Q(string name) => req.Query[name].FirstOrDefault();

            var query = DashboardRenderer.BuildPacketQuery(
                Q("from"), Q("to"), Q("remote"), Q("payload"), Q("run"),
                cfg.ServiceName, cfg.Protocol, maxRows: 10000);

            var packets = await store.QueryAsync(query, ct);
            var csv = CsvExporter.ToCsv(packets);
            var fileName = $"{cfg.ServiceName}_packets_{DateTime.UtcNow:yyyyMMdd_HHmmss}.csv";
            return Results.File(Encoding.UTF8.GetBytes(csv), "text/csv", fileName);
        });

        group.MapGet("/packet/{id:long}", async (long id, IPacketStore store, CancellationToken ct) =>
        {
            var packet = await store.GetByIdAsync(id, ct);
            if (packet is null)
                return Results.NotFound();

            var html = customPacketDetail?.Invoke(cfg, packet)
                       ?? DashboardRenderer.RenderPacketDetail(cfg, packet);

            return Results.Content(html, "text/html", Encoding.UTF8);
        });

        group.MapGet("/failure/{id:long}", async (long id, IPacketStore store, CancellationToken ct) =>
        {
            var failure = await store.GetFailureByIdAsync(id, ct);
            if (failure is null)
                return Results.NotFound();

            var html = DashboardRenderer.RenderFailureDetail(cfg, failure);
            return Results.Content(html, "text/html", Encoding.UTF8);
        });

        group.MapPost("/clear", async (IPacketStore store, CancellationToken ct) =>
        {
            await store.ClearAsync(cfg.ServiceName, cfg.Protocol, ct);
            return Results.Ok(new { cleared = cfg.ServiceName });
        });

        if (cfg.IncludesHandshakes)
        {
            group.MapGet("/handshake/{id:long}", async (long id, IPacketStore store, CancellationToken ct) =>
            {
                var hs = await store.GetHandshakeByIdAsync(id, ct);
                if (hs is null) return Results.NotFound();
                var html = DashboardRenderer.RenderHandshakeDetail(cfg, hs);
                return Results.Content(html, "text/html", Encoding.UTF8);
            });

            group.MapGet("/handshakes-export", async (HttpContext ctx, IPacketStore store, CancellationToken ct) =>
            {
                var req = ctx.Request;
                string? Q(string name) => req.Query[name].FirstOrDefault();

                var query = DashboardRenderer.BuildHandshakeQuery(
                    Q("from"), Q("to"), Q("remote"), Q("run"),
                    cfg.ServiceName, cfg.Protocol, maxRows: 10000);

                var handshakes = await store.QueryHandshakesAsync(query, ct);
                var csv = HandshakeCsvExporter.ToCsv(handshakes);
                var fileName = $"{cfg.ServiceName}_handshakes_{DateTime.UtcNow:yyyyMMdd_HHmmss}.csv";
                return Results.File(Encoding.UTF8.GetBytes(csv), "text/csv", fileName);
            });
        }

        return endpoints;
    }
}
