using System.Globalization;
using System.Text;
using IoTTestServices.Core.Packets;

namespace IoTTestServices.Core.Dashboard;

/// <summary>
/// Renders HTML for every per-service dashboard: packet, failure, and handshake
/// tables, the filter form, and the detail pages.
/// </summary>
public static class DashboardRenderer
{
    public static string RenderDashboard(
        DashboardConfig cfg,
        IReadOnlyList<PacketRecord> packets,
        IReadOnlyList<FailureRecord> failures,
        IReadOnlyList<HandshakeRecord> handshakes,
        int totalPackets,
        int totalFailures,
        int totalHandshakes,
        string queryFrom,
        string queryTo,
        string queryRemote,
        string queryStage,
        string queryPayload,
        string queryRun,
        string rawQueryString)
    {
        var sb = new StringBuilder(8192);
        sb.AppendLine("<!doctype html>");
        sb.Append("<html><head><meta charset=\"utf-8\" /><title>").Append(H(cfg.Title)).AppendLine("</title>");
        AppendStyles(sb);
        AppendScript(sb, cfg.RoutePrefix);
        sb.AppendLine("</head><body>");

        sb.Append("<h2>").Append(H(cfg.Title)).AppendLine("</h2>");
        sb.AppendLine("<p><a href=\"/\">Back to overview</a></p>");

        sb.AppendLine("<form method=\"get\" class=\"filter-bar\">");
        sb.AppendLine("<div class=\"filter-row\">");
        sb.Append("<label>From (UTC): <input type=\"datetime-local\" name=\"from\" value=\"").Append(H(queryFrom)).AppendLine("\" /></label>");
        sb.Append("<label>To (UTC): <input type=\"datetime-local\" name=\"to\" value=\"").Append(H(queryTo)).AppendLine("\" /></label>");
        sb.Append("<label>Remote contains: <input type=\"text\" name=\"remote\" value=\"").Append(H(queryRemote)).AppendLine("\" size=\"15\" /></label>");
        sb.Append("<label>Stage contains: <input type=\"text\" name=\"stage\" value=\"").Append(H(queryStage)).AppendLine("\" size=\"15\" /></label>");
        sb.Append("<label>Payload contains: <input type=\"text\" name=\"payload\" value=\"").Append(H(queryPayload)).AppendLine("\" size=\"15\" /></label>");
        sb.Append("<label>Run id: <input type=\"text\" name=\"run\" value=\"").Append(H(queryRun)).AppendLine("\" size=\"5\" /></label>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class=\"filter-row\">");
        sb.AppendLine("<button type=\"submit\">Apply</button>");
        sb.Append("<a class=\"btn btn-secondary\" href=\"/").Append(cfg.RoutePrefix).AppendLine("/dashboard\">Reset filters</a>");

        sb.AppendLine("<span class=\"quick-filters\">Quick: ");
        sb.AppendLine("<button type=\"button\" onclick=\"setQuickRange(1)\">1h</button>");
        sb.AppendLine("<button type=\"button\" onclick=\"setQuickRange(6)\">6h</button>");
        sb.AppendLine("<button type=\"button\" onclick=\"setQuickRange(24)\">24h</button>");
        sb.AppendLine("<button type=\"button\" onclick=\"setQuickRange(168)\">7d</button>");
        sb.AppendLine("</span>");

        var qs = string.IsNullOrEmpty(rawQueryString) ? "" : rawQueryString.TrimStart('?');
        sb.Append("<a class=\"btn\" href=\"/").Append(cfg.RoutePrefix).Append("/export?").Append(qs).AppendLine("\">Export CSV</a>");
        sb.Append("<button type=\"button\" class=\"btn btn-danger\" onclick=\"clearData()\">Clear all data</button>");
        sb.AppendLine("</div>");
        sb.AppendLine("</form>");

        sb.AppendLine("<div class=\"counts\">");
        sb.Append("Showing <strong>").Append(packets.Count).Append("</strong> of ").Append(totalPackets).Append(" packets");
        sb.Append(" &middot; <strong>").Append(failures.Count).Append("</strong> of ").Append(totalFailures).Append(" failures");
        if (cfg.IncludesHandshakes)
        {
            sb.Append(" &middot; <strong>").Append(handshakes.Count).Append("</strong> of ").Append(totalHandshakes).Append(" handshakes");
        }
        sb.Append(" &middot; <span id=\"refresh-ts\">").Append(H(DateTime.UtcNow.ToString("HH:mm:ss", CultureInfo.InvariantCulture))).Append(" UTC</span>");
        sb.AppendLine("</div>");

        sb.AppendLine("<h3>Observed packets</h3>");
        sb.AppendLine("<div class=\"table-wrap\"><table>");
        sb.AppendLine("<thead><tr><th>Id</th><th>Time (UTC)</th><th>Remote</th><th>Run</th><th>Test</th><th>Bytes</th><th title=\"Server-side handler duration in ms (recorded as service_handle_ns; legacy column was approx_rtt_ms — NOT network RTT)\">Svc ms</th><th title=\"Client sequence parsed from optional payload framing\">Seq</th><th title=\"One-way delay (server timestamp_utc minus client_sent_unix_ns) in ms; subject to clock skew\">OWD ms</th><th>Payload preview</th></tr></thead>");
        sb.AppendLine("<tbody>");

        foreach (var p in packets)
        {
            sb.Append("<tr>");
            sb.Append("<td><a href=\"/").Append(cfg.RoutePrefix).Append("/packet/").Append(p.Id).Append("\">").Append(p.Id).Append("</a></td>");
            sb.Append("<td class=\"ts\">").Append(H(p.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture))).Append("</td>");
            sb.Append("<td>").Append(H(p.RemoteEndpoint)).Append("</td>");
            sb.Append("<td>").Append(p.RunId?.ToString(CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(p.TestId?.ToString(CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(p.PayloadLength).Append("</td>");
            sb.Append("<td>").Append(p.ApproximateRttMs?.ToString("F1", CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(p.ClientSeq?.ToString(CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(FormatOwdMs(p)).Append("</td>");
            sb.Append("<td class=\"payload-preview\"><code>").Append(H(PayloadPreview(p.Payload, 64))).Append("</code></td>");
            sb.AppendLine("</tr>");
        }

        if (packets.Count == 0)
        {
            sb.AppendLine("<tr><td colspan=\"10\" class=\"empty\">No packets recorded for this filter.</td></tr>");
        }

        sb.AppendLine("</tbody></table></div>");

        if (cfg.IncludesHandshakes)
        {
            AppendHandshakesSection(sb, cfg, handshakes, rawQueryString);
        }

        sb.AppendLine("<h3>Failed attempts</h3>");
        sb.AppendLine("<div class=\"table-wrap\"><table>");
        sb.AppendLine("<thead><tr><th>Id</th><th>Time (UTC)</th><th>Remote</th><th>Run</th><th>Stage</th><th>Error</th><th>Exception(s)</th><th>Detail</th></tr></thead>");
        sb.AppendLine("<tbody>");

        foreach (var f in failures)
        {
            sb.Append("<tr>");
            sb.Append("<td><a href=\"/").Append(cfg.RoutePrefix).Append("/failure/").Append(f.Id).Append("\">").Append(f.Id).Append("</a></td>");
            sb.Append("<td class=\"ts\">").Append(H(f.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture))).Append("</td>");
            sb.Append("<td>").Append(H(f.RemoteEndpoint)).Append("</td>");
            sb.Append("<td>").Append(f.RunId?.ToString(CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(H(f.Stage)).Append("</td>");
            sb.Append("<td>").Append(H(f.Error)).Append("</td>");

            var exSummary = string.IsNullOrWhiteSpace(f.InnerExceptionType)
                ? f.ExceptionType
                : $"{f.ExceptionType} -> {f.InnerExceptionType}";
            sb.Append("<td>").Append(H(exSummary ?? "")).Append("</td>");

            // First 300 chars inline; the rest behind an expand button.
            var detail = f.Detail ?? string.Empty;
            if (detail.Length <= 300)
            {
                sb.Append("<td><pre class=\"detail\">").Append(H(detail)).Append("</pre></td>");
            }
            else
            {
                sb.Append("<td><pre class=\"detail\">").Append(H(detail[..300]));
                sb.Append("<span class=\"detail-more\" style=\"display:none\">").Append(H(detail[300..])).Append("</span>");
                sb.Append("</pre><button class=\"btn-expand\" onclick=\"toggleDetail(this)\">Show full detail</button></td>");
            }

            sb.AppendLine("</tr>");
        }

        if (failures.Count == 0)
        {
            sb.AppendLine("<tr><td colspan=\"8\" class=\"empty\">No failed attempts recorded for this filter.</td></tr>");
        }

        sb.AppendLine("</tbody></table></div>");
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static string RenderPacketDetail(DashboardConfig cfg, PacketRecord p)
    {
        var sb = new StringBuilder(4096);
        sb.AppendLine("<!doctype html>");
        sb.Append("<html><head><meta charset=\"utf-8\" /><title>").Append(H(cfg.Title)).AppendLine(" - Packet Detail</title>");
        AppendStyles(sb);
        sb.AppendLine("</head><body>");
        sb.Append("<h2>").Append(H(cfg.Title)).AppendLine(" - Packet Detail</h2>");
        sb.Append("<p><a href=\"/").Append(cfg.RoutePrefix).AppendLine("/dashboard\">Back to dashboard</a></p>");
        sb.AppendLine("<table class=\"detail-table\">");

        Row(sb, "Id", p.Id.ToString(CultureInfo.InvariantCulture));
        Row(sb, "Timestamp (UTC)", H(p.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture)));
        Row(sb, "Service", H(p.ServiceName));
        Row(sb, "Protocol", H(p.Protocol.ToString()));
        Row(sb, "Local endpoint", H(p.LocalEndpoint));
        Row(sb, "Remote endpoint", H(p.RemoteEndpoint));
        Row(sb, "Payload length", p.PayloadLength.ToString(CultureInfo.InvariantCulture));
        Row(sb, "approx_rtt_ms (deprecated)", p.ApproximateRttMs?.ToString("F3", CultureInfo.InvariantCulture) ?? "");
        Row(sb, "service_handle_ns", p.ServiceHandleNs?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "recv_monotonic_ns", p.RecvMonotonicNs?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "client_seq", p.ClientSeq?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "client_sent_unix_ns", p.ClientSentUnixNs?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "OWD ms (server recv - client sent)", FormatOwdMs(p));
        Row(sb, "Test Id", p.TestId?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Run Id", p.RunId?.ToString(CultureInfo.InvariantCulture) ?? "");

        var payloadUtf8 = Encoding.UTF8.GetString(p.Payload);
        Row(sb, "Payload (UTF-8)", "<pre class=\"payload\">" + H(payloadUtf8) + "</pre>");

        var payloadBase64 = Convert.ToBase64String(p.Payload);
        Row(sb, "Payload (base64)", "<code class=\"payload\">" + H(payloadBase64) + "</code>");

        Row(sb, "Payload (hex)", "<pre class=\"payload hex\">" + H(HexDump(p.Payload)) + "</pre>");

        sb.AppendLine("</table>");

        sb.AppendLine("<h3>Response packet</h3>");
        sb.AppendLine("<table class=\"detail-table\">");
        Row(sb, "Direction", H(cfg.EchoDirectionLabel));
        Row(sb, "Source endpoint", H(p.LocalEndpoint));
        Row(sb, "Destination endpoint", H(p.RemoteEndpoint));
        Row(sb, "Payload length (bytes)", p.PayloadLength.ToString(CultureInfo.InvariantCulture));
        Row(sb, "Payload (UTF-8)", "<code>" + H(payloadUtf8) + "</code>");
        Row(sb, "Payload (base64)", "<code>" + H(payloadBase64) + "</code>");
        sb.AppendLine("</table>");

        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    private static void AppendHandshakesSection(
        StringBuilder sb,
        DashboardConfig cfg,
        IReadOnlyList<HandshakeRecord> handshakes,
        string rawQueryString)
    {
        var qs = string.IsNullOrEmpty(rawQueryString) ? "" : rawQueryString.TrimStart('?');
        sb.AppendLine("<h3>Handshakes</h3>");
        sb.Append("<p><a class=\"btn\" href=\"/").Append(cfg.RoutePrefix).Append("/handshakes-export?").Append(qs).AppendLine("\">Export handshakes CSV</a></p>");
        sb.AppendLine("<div class=\"table-wrap\"><table>");
        sb.AppendLine("<thead><tr><th>Id</th><th>Started (UTC)</th><th>Remote</th><th>Run</th><th>Outcome</th><th>Negotiated</th><th>Cipher</th><th>Cert</th><th>Dur ms</th><th>HVR</th><th>CH retx</th><th>Final retx</th></tr></thead>");
        sb.AppendLine("<tbody>");

        foreach (var h in handshakes)
        {
            sb.Append("<tr>");
            sb.Append("<td><a href=\"/").Append(cfg.RoutePrefix).Append("/handshake/").Append(h.Id).Append("\">").Append(h.Id).Append("</a></td>");
            sb.Append("<td class=\"ts\">").Append(H(h.StartedUtc.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture))).Append("</td>");
            sb.Append("<td>").Append(H(h.RemoteEndpoint)).Append("</td>");
            sb.Append("<td>").Append(h.RunId?.ToString(CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(H(h.Outcome)).Append("</td>");
            sb.Append("<td>").Append(H(h.NegotiatedProtocol ?? "")).Append("</td>");
            sb.Append("<td>").Append(H(h.NegotiatedCipherSuite ?? "")).Append("</td>");
            sb.Append("<td>").Append(H(h.ServerCertType ?? "")).Append("</td>");
            sb.Append("<td>").Append(h.DurationMs?.ToString("F1", CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(BoolCell(h.HelloVerifyUsed)).Append("</td>");
            sb.Append("<td>").Append(h.ClientHelloRetransmits?.ToString(CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.Append("<td>").Append(h.PostHandshakeRetransmits?.ToString(CultureInfo.InvariantCulture) ?? "").Append("</td>");
            sb.AppendLine("</tr>");
        }

        if (handshakes.Count == 0)
        {
            sb.AppendLine("<tr><td colspan=\"12\" class=\"empty\">No handshakes recorded for this filter.</td></tr>");
        }

        sb.AppendLine("</tbody></table></div>");
    }

    public static string RenderHandshakeDetail(DashboardConfig cfg, HandshakeRecord h)
    {
        var sb = new StringBuilder(4096);
        sb.AppendLine("<!doctype html>");
        sb.Append("<html><head><meta charset=\"utf-8\" /><title>").Append(H(cfg.Title)).AppendLine(" - Handshake Detail</title>");
        AppendStyles(sb);
        sb.AppendLine("</head><body>");
        sb.Append("<h2>").Append(H(cfg.Title)).AppendLine(" - Handshake Detail</h2>");
        sb.Append("<p><a href=\"/").Append(cfg.RoutePrefix).AppendLine("/dashboard\">Back to dashboard</a></p>");
        sb.AppendLine("<table class=\"detail-table\">");

        Row(sb, "Id", h.Id.ToString(CultureInfo.InvariantCulture));
        Row(sb, "Started (UTC)", H(h.StartedUtc.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture)));
        Row(sb, "Completed (UTC)", H(h.CompletedUtc?.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture) ?? ""));
        Row(sb, "Duration ms", h.DurationMs?.ToString("F3", CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Service", H(h.ServiceName));
        Row(sb, "Protocol", H(h.Protocol.ToString()));
        Row(sb, "Remote endpoint", H(h.RemoteEndpoint));
        Row(sb, "Outcome", H(h.Outcome));
        Row(sb, "ClientHello version", H(h.ClientHelloVersion ?? ""));
        Row(sb, "Offered cipher count", h.OfferedCipherCount?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Offered ciphers (JSON)", "<code>" + H(h.OfferedCiphersJson ?? "") + "</code>");
        Row(sb, "Negotiated protocol", H(h.NegotiatedProtocol ?? ""));
        Row(sb, "Negotiated cipher", H(h.NegotiatedCipherSuite ?? ""));
        Row(sb, "Negotiated cipher id", h.NegotiatedCipherSuiteId?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Server cert type", H(h.ServerCertType ?? ""));
        Row(sb, "Legacy cipher used", BoolCell(h.LegacyCipherUsed));
        Row(sb, "HelloVerify used", BoolCell(h.HelloVerifyUsed));
        Row(sb, "ClientHello retransmits", h.ClientHelloRetransmits?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Post-handshake retransmits", h.PostHandshakeRetransmits?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Alert level", h.AlertLevel?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Alert description", H(h.AlertDescription ?? ""));
        Row(sb, "Run Id", h.RunId?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Failure detail", "<pre class=\"payload\">" + H(h.FailureDetail ?? "") + "</pre>");

        sb.AppendLine("</table>");
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    private static string BoolCell(bool? value) =>
        value is null ? "" : (value.Value ? "yes" : "no");

    // Server timestamp minus client_sent_unix_ns, in ms. Empty for unframed or
    // sanity-rejected packets. Rule set lives in OwdCalculation so dashboard,
    // exports, and run summaries all agree.
    private static string FormatOwdMs(PacketRecord p) =>
        OwdCalculation.TryCompute(p, out var owdMs)
            ? owdMs.ToString("F1", CultureInfo.InvariantCulture)
            : string.Empty;

    public static string RenderFailureDetail(DashboardConfig cfg, FailureRecord f)
    {
        var sb = new StringBuilder(4096);
        sb.AppendLine("<!doctype html>");
        sb.Append("<html><head><meta charset=\"utf-8\" /><title>").Append(H(cfg.Title)).AppendLine(" - Failure Detail</title>");
        AppendStyles(sb);
        sb.AppendLine("</head><body>");
        sb.Append("<h2>").Append(H(cfg.Title)).AppendLine(" - Failure Detail</h2>");
        sb.Append("<p><a href=\"/").Append(cfg.RoutePrefix).AppendLine("/dashboard\">Back to dashboard</a></p>");
        sb.AppendLine("<table class=\"detail-table\">");

        Row(sb, "Id", f.Id.ToString(CultureInfo.InvariantCulture));
        Row(sb, "Timestamp (UTC)", H(f.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture)));
        Row(sb, "Service", H(f.ServiceName));
        Row(sb, "Protocol", H(f.Protocol.ToString()));
        Row(sb, "Remote endpoint", H(f.RemoteEndpoint));
        Row(sb, "Stage", H(f.Stage));
        Row(sb, "Error", H(f.Error));
        Row(sb, "Exception type", H(f.ExceptionType ?? ""));
        Row(sb, "Inner exception type", H(f.InnerExceptionType ?? ""));
        Row(sb, "Run Id", f.RunId?.ToString(CultureInfo.InvariantCulture) ?? "");
        Row(sb, "Full detail", "<pre class=\"payload\">" + H(f.Detail ?? "") + "</pre>");

        sb.AppendLine("</table>");
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static PacketQuery BuildPacketQuery(
        string? from, string? to, string? remote, string? payload, string? run,
        string serviceName, TransportProtocol protocol, int maxRows = 200)
    {
        var q = new PacketQuery
        {
            ServiceName = serviceName,
            Protocol = protocol,
            MaxRows = maxRows
        };

        if (DateTime.TryParse(from, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var f))
            q.FromUtc = f.ToUniversalTime();

        if (DateTime.TryParse(to, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var t))
            q.ToUtc = t.ToUniversalTime();

        if (!string.IsNullOrWhiteSpace(remote))
            q.RemoteEndpointContains = remote;

        if (!string.IsNullOrWhiteSpace(payload))
            q.PayloadContains = payload;

        if (long.TryParse(run, NumberStyles.Integer, CultureInfo.InvariantCulture, out var runId))
            q.RunId = runId;

        return q;
    }

    public static FailureQuery BuildFailureQuery(
        string? from, string? to, string? remote, string? stage, string? run,
        string serviceName, TransportProtocol protocol, int maxRows = 200)
    {
        var q = new FailureQuery
        {
            ServiceName = serviceName,
            Protocol = protocol,
            MaxRows = maxRows
        };

        if (DateTime.TryParse(from, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var f))
            q.FromUtc = f.ToUniversalTime();

        if (DateTime.TryParse(to, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var t))
            q.ToUtc = t.ToUniversalTime();

        if (!string.IsNullOrWhiteSpace(remote))
            q.RemoteEndpointContains = remote;

        if (!string.IsNullOrWhiteSpace(stage))
            q.StageContains = stage;

        if (long.TryParse(run, NumberStyles.Integer, CultureInfo.InvariantCulture, out var runId))
            q.RunId = runId;

        return q;
    }

    public static HandshakeQuery BuildHandshakeQuery(
        string? from, string? to, string? remote, string? run,
        string serviceName, TransportProtocol protocol, int maxRows = 200)
    {
        var q = new HandshakeQuery
        {
            ServiceName = serviceName,
            Protocol = protocol,
            MaxRows = maxRows
        };

        if (DateTime.TryParse(from, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var f))
            q.FromUtc = f.ToUniversalTime();

        if (DateTime.TryParse(to, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var t))
            q.ToUtc = t.ToUniversalTime();

        if (!string.IsNullOrWhiteSpace(remote))
            q.RemoteEndpointContains = remote;

        if (long.TryParse(run, NumberStyles.Integer, CultureInfo.InvariantCulture, out var runId))
            q.RunId = runId;

        return q;
    }

    private static void Row(StringBuilder sb, string name, string value)
    {
        sb.Append("<tr><th>").Append(H(name)).Append("</th><td>").Append(value).AppendLine("</td></tr>");
    }

    private static string PayloadPreview(byte[] payload, int maxChars)
    {
        if (payload is null or { Length: 0 })
            return string.Empty;

        // UTF-8 first, fall back to hex for non-printable bytes
        var text = Encoding.UTF8.GetString(payload);
        var printable = true;
        for (var i = 0; i < Math.Min(text.Length, maxChars); i++)
        {
            var c = text[i];
            if (c != '\n' && c != '\r' && c != '\t' && (c < ' ' || c == '\ufffd'))
            {
                printable = false;
                break;
            }
        }

        if (printable)
        {
            return text.Length > maxChars ? text[..maxChars] + "..." : text;
        }

        var hexLen = Math.Min(payload.Length, maxChars / 3);
        var sb = new StringBuilder(hexLen * 3);
        for (var i = 0; i < hexLen; i++)
        {
            if (i > 0) sb.Append(' ');
            sb.Append(payload[i].ToString("X2"));
        }

        if (payload.Length > hexLen) sb.Append("...");
        return sb.ToString();
    }

    private static string HexDump(byte[] data)
    {
        if (data is null or { Length: 0 })
            return "(empty)";

        var sb = new StringBuilder();
        for (var offset = 0; offset < data.Length; offset += 16)
        {
            sb.Append(offset.ToString("X8")).Append("  ");

            var lineLen = Math.Min(16, data.Length - offset);
            for (var i = 0; i < 16; i++)
            {
                if (i < lineLen)
                    sb.Append(data[offset + i].ToString("X2")).Append(' ');
                else
                    sb.Append("   ");

                if (i == 7) sb.Append(' ');
            }

            sb.Append(" |");
            for (var i = 0; i < lineLen; i++)
            {
                var b = data[offset + i];
                sb.Append(b is >= 0x20 and < 0x7F ? (char)b : '.');
            }

            sb.AppendLine("|");
        }

        return sb.ToString();
    }

    private static void AppendStyles(StringBuilder sb)
    {
        sb.AppendLine("""
<style>
  body { font-family: sans-serif; margin: 1rem; background: #fff; color: #222; }
  a { color: #0645ad; text-decoration: none; }
  a:hover { text-decoration: underline; }
  h2 { margin-bottom: 0.3rem; }
  h3 { margin-top: 1.5rem; margin-bottom: 0.4rem; }

  .filter-bar { margin-bottom: 0.8rem; }
  .filter-row { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 0.4rem; }
  .filter-row label { font-size: 0.85rem; }
  .filter-row input { font-size: 0.85rem; padding: 2px 4px; }
  .quick-filters { font-size: 0.85rem; }
  .quick-filters button { font-size: 0.8rem; padding: 1px 6px; cursor: pointer; }

  .btn { display: inline-block; padding: 3px 10px; font-size: 0.85rem; border: 1px solid #aaa; background: #f5f5f5;
         color: #222; cursor: pointer; border-radius: 3px; text-decoration: none; }
  .btn:hover { background: #e8e8e8; }
  .btn-secondary { border-color: #999; }
  .btn-danger { background: #c0392b; color: #fff; border-color: #a93226; }
  .btn-danger:hover { background: #e74c3c; }
  .btn-expand { font-size: 0.75rem; padding: 1px 6px; cursor: pointer; margin-top: 2px; }

  .counts { font-size: 0.85rem; color: #555; margin-bottom: 0.5rem; }

  .table-wrap { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; }
  th, td { border: 1px solid #ccc; padding: 4px 6px; font-size: 0.85rem; text-align: left; vertical-align: top; }
  th { background: #f5f5f5; white-space: nowrap; }
  tr:nth-child(even) { background: #fafafa; }
  td.ts { white-space: nowrap; font-variant-numeric: tabular-nums; }
  td.empty { text-align: center; color: #999; font-style: italic; }
  .payload-preview { max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .payload-preview code { font-size: 0.8rem; }

  .detail-table { width: auto; }
  .detail-table th { width: 160px; }
  pre.payload { white-space: pre-wrap; word-break: break-all; max-height: 400px; overflow-y: auto;
                background: #f9f9f9; padding: 6px; margin: 0; font-size: 0.8rem; }
  pre.hex { font-family: 'Consolas', 'Courier New', monospace; }
  pre.detail { white-space: pre-wrap; word-break: break-all; font-size: 0.8rem; margin: 0;
               max-width: 500px; }
  code { font-family: monospace; font-size: 0.85rem; word-break: break-all; }
</style>
""");
    }

    private static void AppendScript(StringBuilder sb, string routePrefix)
    {
        sb.AppendLine("<script>");
        sb.AppendLine("function setQuickRange(hours) {");
        sb.AppendLine("  var now = new Date();");
        sb.AppendLine("  var from = new Date(now.getTime() - hours * 3600000);");
        sb.AppendLine("  function fmt(d) {");
        sb.AppendLine("    return d.getUTCFullYear() + '-' +");
        sb.AppendLine("      String(d.getUTCMonth()+1).padStart(2,'0') + '-' +");
        sb.AppendLine("      String(d.getUTCDate()).padStart(2,'0') + 'T' +");
        sb.AppendLine("      String(d.getUTCHours()).padStart(2,'0') + ':' +");
        sb.AppendLine("      String(d.getUTCMinutes()).padStart(2,'0');");
        sb.AppendLine("  }");
        sb.AppendLine("  document.querySelector('input[name=\"from\"]').value = fmt(from);");
        sb.AppendLine("  document.querySelector('input[name=\"to\"]').value = fmt(now);");
        sb.AppendLine("  document.querySelector('form').submit();");
        sb.AppendLine("}");
        sb.AppendLine("function clearData() {");
        sb.AppendLine("  if (confirm('Delete ALL recorded packets, failures, and tests for this service? This cannot be undone.')) {");
        sb.Append("    fetch('/").Append(routePrefix).AppendLine("/clear', { method: 'POST' })");
        sb.AppendLine("      .then(function(r) { if (r.ok) location.reload(); else alert('Clear failed: ' + r.status); })");
        sb.AppendLine("      .catch(function(e) { alert('Clear failed: ' + e); });");
        sb.AppendLine("  }");
        sb.AppendLine("}");
        sb.AppendLine("function toggleDetail(btn) {");
        sb.AppendLine("  var span = btn.previousElementSibling.querySelector('.detail-more');");
        sb.AppendLine("  if (span.style.display === 'none') {");
        sb.AppendLine("    span.style.display = 'inline';");
        sb.AppendLine("    btn.textContent = 'Collapse';");
        sb.AppendLine("  } else {");
        sb.AppendLine("    span.style.display = 'none';");
        sb.AppendLine("    btn.textContent = 'Show full detail';");
        sb.AppendLine("  }");
        sb.AppendLine("}");
        sb.AppendLine("</script>");
    }

    private static string H(string? value) => HtmlEncoder.Escape(value);
}
