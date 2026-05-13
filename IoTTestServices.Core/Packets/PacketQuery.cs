namespace IoTTestServices.Core.Packets;

public sealed class PacketQuery
{
    public string? ServiceName { get; set; }
    public TransportProtocol? Protocol { get; set; }
    public DateTime? FromUtc { get; set; }
    public DateTime? ToUtc { get; set; }
    public string? RemoteEndpointContains { get; set; }
    public string? PayloadContains { get; set; }
    public long? RunId { get; set; }
    public int? MaxRows { get; set; }
}
