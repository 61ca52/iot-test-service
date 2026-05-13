using System.Diagnostics;
using Microsoft.Extensions.Options;

namespace IoTTestServices.Services;

/// <summary>
/// Supervises the <c>openvpn</c> child process. Starts it, waits for the tunnel
/// interface, and exposes the result via <see cref="OpenVpnStatus"/>. The .NET host
/// stays the single main process in the container.
/// </summary>
public sealed class OpenVpnSupervisorService : BackgroundService
{
    private readonly ILogger<OpenVpnSupervisorService> _logger;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly OpenVpnStatus _status;
    private readonly OpenVpnOptions _options;

    private Process? _openVpnProcess;

    public OpenVpnSupervisorService(
        ILogger<OpenVpnSupervisorService> logger,
        IHostApplicationLifetime lifetime,
        OpenVpnStatus status,
        IOptions<OpenVpnOptions> options)
    {
        _logger = logger;
        _lifetime = lifetime;
        _status = status;
        _options = options.Value;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // The four bootstrap log lines below are matched by DockerSetup/test_container.sh.
        // Do not change their wording.
        _logger.LogInformation("Starting IoT Test Services with OpenVPN...");

        _status.State = "starting";
        _status.ConfigPresent = File.Exists(_options.ConfigPath);

        if (!_status.ConfigPresent)
        {
            _logger.LogWarning("{ConfigPath} not found - running without VPN", _options.ConfigPath);
            _status.State = "no-config";
            return;
        }

        _logger.LogInformation("Starting OpenVPN client...");

        var startInfo = new ProcessStartInfo
        {
            FileName = "openvpn",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };

        startInfo.ArgumentList.Add("--config");
        startInfo.ArgumentList.Add(_options.ConfigPath);
        startInfo.ArgumentList.Add("--log");
        startInfo.ArgumentList.Add(_options.LogPath);

        try
        {
            _openVpnProcess = new Process
            {
                StartInfo = startInfo,
                EnableRaisingEvents = true
            };

            _openVpnProcess.Exited += (_, _) =>
            {
                var exitCode = _openVpnProcess?.ExitCode;
                _status.LastExitCode = exitCode;
                _status.State = "exited";

                if (_options.DumpLogOnFailure)
                {
                    _ = Task.Run(DumpOpenVpnLogAsync, CancellationToken.None);
                }

                if (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogError("OpenVPN process exited with code {ExitCode}. Stopping application.", exitCode);
                    _lifetime.StopApplication();
                }
            };

            if (!_openVpnProcess.Start())
            {
                _logger.LogError("Failed to start OpenVPN process.");
                _status.State = "failed-start";
                if (_options.DumpLogOnFailure)
                {
                    await DumpOpenVpnLogAsync();
                }
                _lifetime.StopApplication();
                return;
            }

            _ = Task.Run(() => PumpOutputAsync(_openVpnProcess, stoppingToken), stoppingToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error starting OpenVPN process.");
            _status.State = "failed-start";
            if (_options.DumpLogOnFailure)
            {
                await DumpOpenVpnLogAsync();
            }
            _lifetime.StopApplication();
            return;
        }

        _logger.LogInformation("Waiting for VPN connection...");
        _status.State = "connecting";

        var connected = await WaitForTunInterfaceAsync(_options.InterfaceName, stoppingToken);
        if (connected)
        {
            _status.Connected = true;
            _status.State = "connected";

            var vpnIp = await TryGetInterfaceAddressAsync(_options.InterfaceName, stoppingToken);
            if (!string.IsNullOrWhiteSpace(vpnIp))
            {
                _status.VpnIp = vpnIp;
                _logger.LogInformation("VPN connected on {Interface} with IP {Ip}", _options.InterfaceName, vpnIp);
            }
        }
        else
        {
            _status.Connected = false;
            _status.State = "connection-timeout";

            _logger.LogWarning(
                "VPN connection timeout - services may not be accessible via VPN. Check {LogPath} for details.",
                _options.LogPath);

            if (_options.DumpLogOnFailure)
            {
                await DumpOpenVpnLogAsync();
            }
        }

        // .NET services start regardless of VPN outcome; /status exposes the VPN
        // state so an operator can diagnose without restarting the container.
        _logger.LogInformation("Starting .NET services...");

        while (!stoppingToken.IsCancellationRequested)
        {
            // Exited handler already requested shutdown; just wait.
            if (_openVpnProcess is { HasExited: true })
                break;

            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }

        await StopOpenVpnAsync();
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await StopOpenVpnAsync();
        await base.StopAsync(cancellationToken);
    }

    private async Task DumpOpenVpnLogAsync()
    {
        try
        {
            if (!File.Exists(_options.LogPath))
            {
                _logger.LogWarning("OpenVPN log file {LogPath} not found.", _options.LogPath);
                return;
            }

            var content = await File.ReadAllTextAsync(_options.LogPath);
            if (string.IsNullOrWhiteSpace(content))
            {
                _logger.LogWarning("OpenVPN log file {LogPath} is empty.", _options.LogPath);
                return;
            }

            Console.Write($"\n──── OpenVPN log start ────\n{content}\n──── OpenVPN log end ────\n");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read OpenVPN log file {LogPath}.", _options.LogPath);
        }
    }

    private async Task StopOpenVpnAsync()
    {
        if (_openVpnProcess is null)
            return;

        try
        {
            if (!_openVpnProcess.HasExited)
            {
                _logger.LogInformation("Stopping OpenVPN process...");
                _openVpnProcess.Kill(entireProcessTree: true);
                await _openVpnProcess.WaitForExitAsync();
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error while stopping OpenVPN process.");
        }
    }

    // OpenVPN writes to LogPath itself; just drain stdout so the pipe doesn't fill.
    private static async Task PumpOutputAsync(Process process, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && !process.HasExited)
            {
                var line = await process.StandardOutput.ReadLineAsync();
                if (line is null)
                    break;
            }
        }
        catch
        {
            // process exiting mid-read; ignore
        }
    }

    private async Task<bool> WaitForTunInterfaceAsync(string iface, CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(_options.InitialDelaySeconds), ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return false;
        }

        for (var i = 1; i <= _options.ConnectionAttempts && !ct.IsCancellationRequested; i++)
        {
            if (await IsInterfaceUpAsync(iface, ct))
            {
                _logger.LogInformation("VPN connected successfully!");
                return true;
            }

            _logger.LogDebug("Waiting for {Interface} interface... ({Attempt}/{MaxAttempts})",
                iface, i, _options.ConnectionAttempts);
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(_options.ConnectionAttemptDelaySeconds), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
        }

        return false;
    }

    private static async Task<bool> IsInterfaceUpAsync(string iface, CancellationToken ct)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "ip",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };

        startInfo.ArgumentList.Add("addr");
        startInfo.ArgumentList.Add("show");
        startInfo.ArgumentList.Add(iface);

        try
        {
            using var proc = Process.Start(startInfo);
            if (proc is null)
                return false;

            await proc.WaitForExitAsync(ct);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<string?> TryGetInterfaceAddressAsync(string iface, CancellationToken ct)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "sh",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };

        startInfo.ArgumentList.Add("-c");
        startInfo.ArgumentList.Add($"ip -4 addr show {iface} | grep -oP '(?<=inet\\s)\\d+(\\.\\d+){{3}}' || true");

        try
        {
            using var proc = Process.Start(startInfo);
            if (proc is null)
                return null;

            var output = await proc.StandardOutput.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct);

            var line = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .FirstOrDefault();

            return string.IsNullOrWhiteSpace(line) ? null : line;
        }
        catch
        {
            return null;
        }
    }
}
