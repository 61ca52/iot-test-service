namespace IoTTestServices.Echo.Udp;

/// <summary>UDP echo settings. Bound to <c>EchoServices:Udp</c>.</summary>
public sealed class UdpEchoOptions
{
    public bool Enabled { get; set; } = true;
    public int Port { get; set; } = 5001;
    public string BindAddress { get; set; } = "0.0.0.0";
}
