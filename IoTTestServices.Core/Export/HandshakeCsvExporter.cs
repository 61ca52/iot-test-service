using System.Globalization;
using System.Text;
using IoTTestServices.Core.Packets;

namespace IoTTestServices.Core.Export;

/// <summary>R-friendly snake_case CSV for <c>/{protocol}/handshakes-export</c>.</summary>
public static class HandshakeCsvExporter
{
    public static string ToCsv(IEnumerable<HandshakeRecord> handshakes)
    {
        var sb = new StringBuilder();
        sb.AppendLine("id,started_utc,completed_utc,duration_ms,service,protocol,remote_endpoint,outcome,client_hello_version,offered_cipher_count,negotiated_protocol,negotiated_cipher_suite,negotiated_cipher_suite_id,server_cert_type,legacy_cipher_used,hello_verify_used,post_handshake_retransmits,client_hello_retransmits,alert_level,alert_description,run_id,offered_ciphers_json,failure_detail");

        foreach (var h in handshakes)
        {
            sb.Append(h.Id).Append(',')
              .Append(Escape(h.StartedUtc.ToString("O", CultureInfo.InvariantCulture))).Append(',')
              .Append(Escape(h.CompletedUtc?.ToString("O", CultureInfo.InvariantCulture) ?? string.Empty)).Append(',')
              .Append(h.DurationMs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',')
              .Append(Escape(h.ServiceName)).Append(',')
              .Append(Escape(h.Protocol.ToString())).Append(',')
              .Append(Escape(h.RemoteEndpoint)).Append(',')
              .Append(Escape(h.Outcome)).Append(',')
              .Append(Escape(h.ClientHelloVersion ?? string.Empty)).Append(',')
              .Append(h.OfferedCipherCount?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',')
              .Append(Escape(h.NegotiatedProtocol ?? string.Empty)).Append(',')
              .Append(Escape(h.NegotiatedCipherSuite ?? string.Empty)).Append(',')
              .Append(h.NegotiatedCipherSuiteId?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',')
              .Append(Escape(h.ServerCertType ?? string.Empty)).Append(',')
              .Append(BoolToCsv(h.LegacyCipherUsed)).Append(',')
              .Append(BoolToCsv(h.HelloVerifyUsed)).Append(',')
              .Append(h.PostHandshakeRetransmits?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',')
              .Append(h.ClientHelloRetransmits?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',')
              .Append(h.AlertLevel?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',')
              .Append(Escape(h.AlertDescription ?? string.Empty)).Append(',')
              .Append(h.RunId?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',')
              .Append(Escape(h.OfferedCiphersJson ?? string.Empty)).Append(',')
              .Append(Escape(h.FailureDetail ?? string.Empty))
              .AppendLine();
        }

        return sb.ToString();
    }

    private static string BoolToCsv(bool? value) =>
        value is null ? string.Empty : (value.Value ? "true" : "false");

    private static string Escape(string value)
    {
        if (value.IndexOfAny([',', '"', '\n', '\r']) < 0)
            return value;

        return $"\"{value.Replace("\"", "\"\"")}\"";
    }
}
