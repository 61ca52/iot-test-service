using System.Globalization;
using System.Text;
using IoTTestServices.Core.Dashboard;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Services;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IoTTestServices.Mirror.Http;

/// <summary>
/// Registration and dashboard wiring for the HTTP mirror service. The packet-detail
/// page reconstructs the response the server would have returned.
/// </summary>
public static class HttpDashboardEndpoints
{
    public static IServiceCollection AddHttpMirror(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<HttpMirrorOptions>(configuration.GetSection("EchoServices:Http"));
        services.AddHostedService<HttpMirrorService>();
        return services;
    }

    public static IEndpointRouteBuilder MapHttpDashboard(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapServiceDashboard(
            new DashboardConfig
            {
                Title = "HTTP Mirror Dashboard",
                ServiceName = EchoServiceNames.Http,
                Protocol = TransportProtocol.Http,
                RoutePrefix = "http",
                EchoDirectionLabel = "Server -> Client (HTTP mirror)"
            },
            customPacketDetail: RenderHttpPacketDetail);

    private static string RenderHttpPacketDetail(DashboardConfig cfg, PacketRecord p)
    {
        var baseHtml = DashboardRenderer.RenderPacketDetail(cfg, p);

        var payloadUtf8 = Encoding.UTF8.GetString(p.Payload);
        var firstLineEnd = payloadUtf8.IndexOf('\n');
        var requestLine = firstLineEnd >= 0
            ? payloadUtf8[..firstLineEnd].TrimEnd('\r')
            : payloadUtf8.TrimEnd('\r');

        var response = new StringBuilder();
        response.AppendLine("HTTP/1.1 200 OK");
        response.AppendLine("Content-Type: text/plain");
        response.AppendLine("Connection: close");
        response.AppendLine();
        response.AppendLine("=== HTTP Mirror Service ===");
        response.AppendLine();
        response.AppendLine("Request: " + requestLine);
        response.AppendLine();
        response.AppendLine("Headers:");

        if (firstLineEnd >= 0 && firstLineEnd + 1 < payloadUtf8.Length)
        {
            foreach (var headerLine in payloadUtf8[(firstLineEnd + 1)..].Split('\n'))
            {
                var trimmed = headerLine.TrimEnd('\r');
                if (trimmed.Length > 0)
                    response.AppendLine("  " + trimmed);
            }
        }

        response.AppendLine();
        response.AppendLine("Remote Endpoint: " + p.RemoteEndpoint);
        response.AppendLine("Time: " + p.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));

        var preview = "<h3>Response preview</h3><pre>" + HtmlEncoder.Escape(response.ToString()) + "</pre>";
        return baseHtml.Replace("</body>", preview + "</body>");
    }
}
