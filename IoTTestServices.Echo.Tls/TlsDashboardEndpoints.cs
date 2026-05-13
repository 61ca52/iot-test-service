using IoTTestServices.Core.Dashboard;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Services;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IoTTestServices.Echo.Tls;

/// <summary>Registration and dashboard wiring for the TLS echo service.</summary>
public static class TlsDashboardEndpoints
{
    public static IServiceCollection AddTlsEcho(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<TlsEchoOptions>(configuration.GetSection("EchoServices:Tls"));
        services.AddHostedService<TlsEchoService>();
        return services;
    }

    public static IEndpointRouteBuilder MapTlsDashboard(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapServiceDashboard(new DashboardConfig
        {
            Title = "TLS Echo Dashboard",
            ServiceName = EchoServiceNames.Tls,
            Protocol = TransportProtocol.Tls,
            RoutePrefix = "tls",
            EchoDirectionLabel = "Server -> Client (echo over TLS)",
            IncludesHandshakes = true
        });
}
