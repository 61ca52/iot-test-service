namespace IoTTestServices.Services;

/// <summary>Runtime OpenVPN status, exposed via <c>/status</c>.</summary>
public sealed class OpenVpnStatus
{
    public bool ConfigPresent { get; set; }
    public bool Connected { get; set; }
    public string? VpnIp { get; set; }
    public int? LastExitCode { get; set; }
    public string State { get; set; } = "initializing";
}
