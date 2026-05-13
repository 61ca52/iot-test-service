using IoTTestServices.Core.Packets;

namespace IoTTestServices.Core.Dashboard;

/// <summary>Per-service configuration for the dashboard renderer.</summary>
public sealed class DashboardConfig
{
    public required string Title { get; init; }
    public required string ServiceName { get; init; }
    public required TransportProtocol Protocol { get; init; }
    public required string RoutePrefix { get; init; }
    public required string EchoDirectionLabel { get; init; }

    /// <summary>
    /// Renders a "Handshakes" section and exposes <c>/{prefix}/handshake/{id}</c> +
    /// <c>/{prefix}/handshakes-export</c>. Used by TLS, DTLS, and HTTPS.
    /// </summary>
    public bool IncludesHandshakes { get; init; }
}
