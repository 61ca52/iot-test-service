using IoTTestServices.Core.Dashboard;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Services;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace IoTTestServices.Echo.Udp;

/// <summary>Registration and dashboard wiring for the UDP echo service.</summary>
public static class UdpDashboardEndpoints
{
    public static IServiceCollection AddUdpEcho(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<UdpEchoOptions>(configuration.GetSection("EchoServices:Udp"));

        // One singleton instance, two registrations: the hosted-service list and
        // the IUdpProbeSink lookup share the live receive loop, which is how
        // server-initiated probes leave from the same source port.
        services.AddSingleton<UdpEchoService>();
        services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<UdpEchoService>());
        services.AddSingleton<IUdpProbeSink>(sp => sp.GetRequiredService<UdpEchoService>());
        return services;
    }

    public static IEndpointRouteBuilder MapUdpDashboard(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapServiceDashboard(new DashboardConfig
        {
            Title = "UDP Echo Dashboard",
            ServiceName = EchoServiceNames.Udp,
            Protocol = TransportProtocol.Udp,
            RoutePrefix = "udp",
            EchoDirectionLabel = "Server -> Client (echo)"
        });
}
