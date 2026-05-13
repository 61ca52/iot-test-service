namespace IoTTestServices.Core.Runs;

/// <summary>
/// HTTP header names used to bind a request to a <see cref="Packets.RunRecord"/>
/// and to upsert experiment metadata. All headers are optional.
/// </summary>
public static class RunHeaders
{
    /// <summary>Numeric run id; wins over remote-endpoint binding.</summary>
    public const string RunId = "X-IoT-Run-Id";

    public const string Modem = "X-IoT-Modem";
    public const string Firmware = "X-IoT-Firmware";
    public const string Imei = "X-IoT-IMEI";
    public const string Iccid = "X-IoT-ICCID";
    public const string OperatorMcc = "X-IoT-Operator-MCC";
    public const string OperatorMnc = "X-IoT-Operator-MNC";
    public const string Apn = "X-IoT-APN";
    public const string Rat = "X-IoT-RAT";
    public const string SimLabel = "X-IoT-SIM";

    /// <summary>
    /// Parses <see cref="RunId"/> from "Name: value" header lines as accumulated by
    /// the HTTP / HTTPS mirror services. Returns null when absent or unparseable;
    /// name match is case-insensitive, value is trimmed.
    /// </summary>
    public static long? TryReadRunId(IReadOnlyList<string> headerLines)
    {
        for (var i = 0; i < headerLines.Count; i++)
        {
            var line = headerLines[i];
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var name = line.AsSpan(0, colon).Trim();
            if (!name.Equals(RunId.AsSpan(), StringComparison.OrdinalIgnoreCase))
                continue;

            var value = line.AsSpan(colon + 1).Trim();
            return long.TryParse(value, out var id) ? id : null;
        }

        return null;
    }
}
