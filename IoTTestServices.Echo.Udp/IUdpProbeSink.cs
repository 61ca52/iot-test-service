using System.Net;

namespace IoTTestServices.Echo.Udp;

/// <summary>
/// Lets server-initiated probes reuse the UDP echo service's bound socket as their
/// source port. Critical for cellular-NAT deployments where the carrier gateway
/// opened a return mapping for <c>echo:5001 ↔ modem:port</c> and would drop any
/// datagram from a different source port.
///
/// When the echo service is disabled or still booting, callers can fall back to an
/// ephemeral UdpClient by checking <see cref="IsAvailable"/>.
/// </summary>
public interface IUdpProbeSink
{
    /// <summary>True once the echo service has bound its socket and is ready to send.</summary>
    bool IsAvailable { get; }

    /// <summary>Address family the bound socket can reach (IPv4 or IPv6, not both).</summary>
    System.Net.Sockets.AddressFamily AddressFamily { get; }

    /// <summary>
    /// Sends <paramref name="data"/> to <paramref name="target"/> through the echo
    /// service's bound socket. Throws if the service is unavailable, the target's
    /// address family doesn't match <see cref="AddressFamily"/>, or the underlying
    /// socket call fails.
    /// </summary>
    Task<int> SendAsync(IPEndPoint target, ReadOnlyMemory<byte> data, CancellationToken ct);
}
