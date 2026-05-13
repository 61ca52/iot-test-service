using IoTTestServices.Core.Dashboard;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Services;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IoTTestServices.Echo.Tcp;

/// <summary>Registration and dashboard wiring for the TCP echo service.</summary>
public static class TcpDashboardEndpoints
{
    public static IServiceCollection AddTcpEcho(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<TcpEchoOptions>(configuration.GetSection("EchoServices:Tcp"));
        services.AddHostedService<TcpEchoService>();
        return services;
    }

    public static IEndpointRouteBuilder MapTcpDashboard(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapServiceDashboard(new DashboardConfig
        {
            Title = "TCP Echo Dashboard",
            ServiceName = EchoServiceNames.Tcp,
            Protocol = TransportProtocol.Tcp,
            RoutePrefix = "tcp",
            EchoDirectionLabel = "Server -> Client (echo)"
        });
}
