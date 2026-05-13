namespace IoTTestServices.Services;

/// <summary>OpenVPN supervisor settings. Bound to the <c>OpenVpn</c> section of <c>appsettings.json</c>.</summary>
public sealed class OpenVpnOptions
{
    public string ConfigPath { get; set; } = "/app/vpn_config.ovpn";
    public string LogPath { get; set; } = "/var/log/openvpn.log";

    /// <summary>Tunnel interface to monitor (e.g. <c>tun0</c>).</summary>
    public string InterfaceName { get; set; } = "tun0";

    /// <summary>Polls of the tunnel interface before giving up.</summary>
    public int ConnectionAttempts { get; set; } = 30;

    /// <summary>Delay between polls of the tunnel interface, in seconds.</summary>
    public int ConnectionAttemptDelaySeconds { get; set; } = 1;

    /// <summary>Initial delay before the first poll, in seconds.</summary>
    public int InitialDelaySeconds { get; set; } = 1;

    /// <summary>
    /// Stop the application if the VPN never comes up. When false (default), .NET
    /// services start regardless and the failure is exposed via /status.
    /// </summary>
    public bool StopOnConnectionFailure { get; set; } = false;

    /// <summary>Dump the OpenVPN log to stdout on connection failure or timeout.</summary>
    public bool DumpLogOnFailure { get; set; } = true;
}
