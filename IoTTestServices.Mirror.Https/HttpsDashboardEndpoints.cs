using System.Globalization;
using System.Text;
using IoTTestServices.Core.Dashboard;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Services;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IoTTestServices.Mirror.Https;

/// <summary>
/// Registration and dashboard wiring for the HTTPS mirror service. The packet-detail
/// page reconstructs the response the server would have returned.
/// </summary>
public static class HttpsDashboardEndpoints
{
    public static IServiceCollection AddHttpsMirror(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<HttpsMirrorOptions>(configuration.GetSection("EchoServices:Https"));
        services.AddHostedService<HttpsMirrorService>();
        return services;
    }

    public static IEndpointRouteBuilder MapHttpsDashboard(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapServiceDashboard(
            new DashboardConfig
            {
                Title = "HTTPS Mirror Dashboard",
                ServiceName = EchoServiceNames.Https,
                Protocol = TransportProtocol.Https,
                RoutePrefix = "https",
                EchoDirectionLabel = "Server -> Client (HTTPS mirror)",
                IncludesHandshakes = true
            },
            customPacketDetail: RenderHttpsPacketDetail);

    private static string RenderHttpsPacketDetail(DashboardConfig cfg, PacketRecord p)
    {
        var baseHtml = DashboardRenderer.RenderPacketDetail(cfg, p);

        var payloadUtf8 = Encoding.UTF8.GetString(p.Payload);
        var lines = payloadUtf8.Split('\n');
        var requestLine = lines.Length > 0 ? lines[0].TrimEnd('\r') : string.Empty;

        // HTTPS service appends "TLS: <ver>" as the last payload line; find it so
        // the response preview matches what was actually sent.
        string? tlsProtocol = null;
        for (var i = lines.Length - 1; i >= 0; i--)
        {
            var candidate = lines[i].Trim();
            if (candidate.Length == 0) continue;
            if (candidate.StartsWith("TLS:", StringComparison.OrdinalIgnoreCase))
            {
                tlsProtocol = candidate["TLS:".Length..].Trim();
                break;
            }
        }

        var response = new StringBuilder();
        response.AppendLine("HTTP/1.1 200 OK");
        response.AppendLine("Content-Type: text/plain");
        response.AppendLine("Connection: close");
        response.AppendLine();
        response.AppendLine("=== HTTPS Mirror Service ===");
        response.AppendLine();
        response.AppendLine("Request: " + requestLine);
        response.AppendLine();
        response.AppendLine("Headers:");

        for (var i = 1; i < lines.Length; i++)
        {
            var trimmed = lines[i].TrimEnd('\r');
            if (string.IsNullOrEmpty(trimmed)) continue;
            if (trimmed.StartsWith("TLS:", StringComparison.OrdinalIgnoreCase)) break;
            response.AppendLine("  " + trimmed);
        }

        response.AppendLine();
        response.AppendLine("Remote Endpoint: " + p.RemoteEndpoint);
        if (!string.IsNullOrEmpty(tlsProtocol))
            response.AppendLine("TLS Protocol: " + tlsProtocol);
        response.AppendLine("Time: " + p.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));

        var preview = "<h3>Response preview</h3><pre>" + HtmlEncoder.Escape(response.ToString()) + "</pre>";
        return baseHtml.Replace("</body>", preview + "</body>");
    }
}
