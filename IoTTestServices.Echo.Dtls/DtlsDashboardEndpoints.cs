using IoTTestServices.Core.Dashboard;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Services;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IoTTestServices.Echo.Dtls;

/// <summary>Registration and dashboard wiring for the DTLS echo service.</summary>
public static class DtlsDashboardEndpoints
{
    public static IServiceCollection AddDtlsEcho(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<DtlsEchoOptions>(configuration.GetSection("EchoServices:Dtls"));
        services.AddHostedService<DtlsEchoService>();
        return services;
    }

    public static IEndpointRouteBuilder MapDtlsDashboard(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapServiceDashboard(new DashboardConfig
        {
            Title = "DTLS Echo Dashboard",
            ServiceName = EchoServiceNames.Dtls,
            Protocol = TransportProtocol.Dtls,
            RoutePrefix = "dtls",
            EchoDirectionLabel = "Server -> Client (echo over DTLS)",
            IncludesHandshakes = true
        });
}
