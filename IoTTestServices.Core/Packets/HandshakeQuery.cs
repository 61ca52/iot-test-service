namespace IoTTestServices.Core.Packets;

public sealed class HandshakeQuery
{
    public string? ServiceName { get; set; }
    public TransportProtocol? Protocol { get; set; }
    public DateTime? FromUtc { get; set; }
    public DateTime? ToUtc { get; set; }
    public string? RemoteEndpointContains { get; set; }

    /// <summary>"success", "failed", "timeout", or "cancelled".</summary>
    public string? Outcome { get; set; }

    public long? RunId { get; set; }
    public int? MaxRows { get; set; }
}
