namespace IoTTestServices;

/// <summary>HTML for <c>GET /</c>.</summary>
internal static class OverviewPage
{
    public static string Render(string buildDate) => $$"""
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>IoT Test Services Overview</title>
  <style>
    body { font-family: sans-serif; margin: 1rem; }
    h3 { margin-bottom: 0.4rem; }
    ul { line-height: 1.7; margin-top: 0; }
    a { text-decoration: none; color: #0645ad; }
    a:hover { text-decoration: underline; }
    .build-info { color: #666; font-size: 0.85em; margin-top: 0; }
    .btn { display: inline-block; padding: 4px 12px; font-size: 0.85rem; border: 1px solid #aaa;
           background: #f5f5f5; color: #222; cursor: pointer; border-radius: 3px; text-decoration: none; }
    .btn:hover { background: #e8e8e8; }
    .btn-danger { background: #c0392b; color: #fff; border-color: #a93226; }
    .btn-danger:hover { background: #e74c3c; }
  </style>
</head>
<body>
  <h2>IoT Test Services - Overview</h2>
  <p class="build-info">Build: {{buildDate}}</p>
  <p>Use these links while connected to the management tunnel.</p>

  <h3>Management</h3>
  <ul>
    <li><a href="/config">Configuration</a></li>
    <li><a href="/status">Status (JSON)</a></li>
    <li><a href="/certificates/authority/rsa">RSA CA certificate (PEM)</a></li>
    <li><a href="/certificates/authority/ecc">ECC CA certificate (PEM)</a></li>
  </ul>

  <h3>Service dashboards</h3>
  <ul>
    <li><a href="/udp/dashboard">UDP Echo</a></li>
    <li><a href="/tcp/dashboard">TCP Echo</a></li>
    <li><a href="/tls/dashboard">TLS Echo</a></li>
    <li><a href="/dtls/dashboard">DTLS Echo</a></li>
    <li><a href="/http/dashboard">HTTP Mirror</a></li>
    <li><a href="/https/dashboard">HTTPS Mirror</a></li>
  </ul>

  <h3>Data management</h3>
  <p>
    <button class="btn btn-danger" onclick="clearAll()">Clear ALL recorded data</button>
    <span style="font-size:0.85rem; color:#666; margin-left:0.5rem;">Removes all packets, failures, and tests across every service.</span>
  </p>

  <script>
  function clearAll() {
    if (confirm('Delete ALL recorded data across ALL services? This cannot be undone.')) {
      fetch('/clear', { method: 'POST' })
        .then(function(r) { if (r.ok) alert('All data cleared.'); else alert('Failed: ' + r.status); })
        .catch(function(e) { alert('Failed: ' + e); });
    }
  }
  </script>
</body>
</html>
""";
}
