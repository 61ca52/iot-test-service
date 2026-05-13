using System.Globalization;
using System.Text;
using IoTTestServices.Core.Packets;

namespace IoTTestServices.Core.Export;

/// <summary>R-friendly snake_case CSV with ISO-8601 timestamps and base64 payloads.</summary>
public static class CsvExporter
{
    public static string ToCsv(IEnumerable<PacketRecord> packets)
    {
        var sb = new StringBuilder();
        sb.AppendLine("id,timestamp_utc,service,protocol,local_endpoint,remote_endpoint,payload_length,approx_rtt_ms,service_handle_ns,recv_monotonic_ns,client_seq,client_sent_unix_ns,test_id,run_id,payload_base64");

        foreach (var p in packets)
        {
            var payloadBase64 = Convert.ToBase64String(p.Payload);
            var rtt = p.ApproximateRttMs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
            var ts = p.TimestampUtc.ToString("O", CultureInfo.InvariantCulture);
            var testId = p.TestId?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
            var runId = p.RunId?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
            var serviceHandleNs = p.ServiceHandleNs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
            var recvMonoNs = p.RecvMonotonicNs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
            var clientSeq = p.ClientSeq?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
            var clientSentNs = p.ClientSentUnixNs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;

            sb.Append(p.Id).Append(',')
              .Append(Escape(ts)).Append(',')
              .Append(Escape(p.ServiceName)).Append(',')
              .Append(Escape(p.Protocol.ToString())).Append(',')
              .Append(Escape(p.LocalEndpoint)).Append(',')
              .Append(Escape(p.RemoteEndpoint)).Append(',')
              .Append(p.PayloadLength).Append(',')
              .Append(rtt).Append(',')
              .Append(serviceHandleNs).Append(',')
              .Append(recvMonoNs).Append(',')
              .Append(clientSeq).Append(',')
              .Append(clientSentNs).Append(',')
              .Append(testId).Append(',')
              .Append(runId).Append(',')
              .Append(Escape(payloadBase64))
              .AppendLine();
        }

        return sb.ToString();
    }

    private static string Escape(string value)
    {
        if (value.IndexOfAny([',', '"', '\n', '\r']) < 0)
            return value;

        return $"\"{value.Replace("\"", "\"\"")}\"";
    }
}
