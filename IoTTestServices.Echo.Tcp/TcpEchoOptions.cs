namespace IoTTestServices.Echo.Tcp;

/// <summary>TCP echo settings. Bound to <c>EchoServices:Tcp</c>.</summary>
public sealed class TcpEchoOptions
{
    public bool Enabled { get; set; } = true;
    public int Port { get; set; } = 5002;
    public string BindAddress { get; set; } = "0.0.0.0";
}
