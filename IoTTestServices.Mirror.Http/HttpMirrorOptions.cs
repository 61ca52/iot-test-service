namespace IoTTestServices.Mirror.Http;

/// <summary>HTTP mirror settings. Bound to <c>EchoServices:Http</c>.</summary>
public sealed class HttpMirrorOptions
{
    public bool Enabled { get; set; } = true;
    public int Port { get; set; } = 80;
    public string BindAddress { get; set; } = "0.0.0.0";
}
