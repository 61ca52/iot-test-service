using System.Reflection;
using IoTTestServices.Core.Logging;
using IoTTestServices.Core.Packets;
using IoTTestServices.Core.Runs;
using IoTTestServices.Core.Storage;
using IoTTestServices.Echo.Dtls;
using IoTTestServices.Echo.Tcp;
using IoTTestServices.Echo.Tls;
using IoTTestServices.Echo.Udp;
using IoTTestServices.Mirror.Http;
using IoTTestServices.Mirror.Https;
using IoTTestServices.Runs;
using IoTTestServices.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;

namespace IoTTestServices;

public sealed class Program
{
    // On-disk schema version. Bump when the database shape changes.
    //   v1: packets / tests / failures
    //   v2: runs + run_id columns
    //   v3: handshakes
    //   v4: monotonic timing + payload framing columns
    //   v5: meta + run_environments
    //   v6: run_summaries + probe_sends
    public const int CurrentSchemaVersion = 6;

    public static async Task Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        ConfigureLogging(builder);
        ConfigureServices(builder);

        var (caName, rsaCaPath, eccCaPath) = ReadCertificateAuthorityConfig(builder.Configuration);

        var app = builder.Build();

        ConfigureRequestPipeline(app);

        var buildDate = ResolveBuildDate();

        app.MapGet("/", () => Results.Content(OverviewPage.Render(buildDate), "text/html"));
        app.MapGet("/dashboard", () => Results.Redirect("/")); // legacy

        app.MapGet("/status", BuildStatusEndpoint());
        app.MapGet("/config", BuildConfigEndpoint(caName, rsaCaPath, eccCaPath));

        app.MapUdpDashboard();
        app.MapTcpDashboard();
        app.MapTlsDashboard();
        app.MapDtlsDashboard();
        app.MapHttpDashboard();
        app.MapHttpsDashboard();

        app.MapRunsApi();

        // schema version + init/migration timestamps, for export compatibility checks
        app.MapGet("/meta", async (IPacketStore store, CancellationToken ct) =>
        {
            var rows = await store.ListMetaAsync(ct);
            return Results.Json(new
            {
                current_schema_version = CurrentSchemaVersion,
                entries = rows
            });
        });

        app.MapPost("/clear", async (IPacketStore store, CancellationToken ct) =>
        {
            await store.ClearAllAsync(ct);
            return Results.Ok(new { cleared = "all" });
        });

        app.MapGet("/certificates/authority", () => Results.Redirect("/certificates/authority/rsa"));
        app.MapGet("/certificates/authority/rsa",
            () => CertificateAuthorityDownload(rsaCaPath, "iot-test-services-ca.crt", "RSA"));
        app.MapGet("/certificates/authority/ecc",
            () => CertificateAuthorityDownload(eccCaPath, "iot-test-services-ca-ecc.crt", "ECC"));

        await EnsureDatabaseSchemaAsync(app);

        var hostBindAddress = builder.Configuration.GetValue<string>("Host:BindAddress", "0.0.0.0");
        var hostPort = builder.Configuration.GetValue<int?>("Host:Port") ?? 8664;
        app.Urls.Add($"http://{hostBindAddress}:{hostPort}");

        await app.RunAsync();
    }

    private static void ConfigureLogging(WebApplicationBuilder builder)
    {
        builder.Logging.ClearProviders();
        builder.Logging.AddConsoleFormatter<TruncatedCategoryConsoleFormatter, ConsoleFormatterOptions>();
        builder.Logging.AddConsole(options =>
        {
            options.FormatterName = TruncatedCategoryConsoleFormatter.FormatterName;
        });
    }

    private static void ConfigureServices(WebApplicationBuilder builder)
    {
        // OpenVPN supervisor; echo services bind 0.0.0.0 and reach clients via tunnel
        builder.Services.Configure<OpenVpnOptions>(builder.Configuration.GetSection("OpenVpn"));
        builder.Services.AddSingleton<OpenVpnStatus>();
        builder.Services.AddHostedService<OpenVpnSupervisorService>();

        builder.Services.AddDbContextFactory<EchoDbContext>(options =>
        {
            var dbPath = builder.Configuration.GetValue<string>("Storage:DatabasePath") ?? "data/echo.sqlite";
            var fullPath = Path.IsPathRooted(dbPath) ? dbPath : Path.Combine(AppContext.BaseDirectory, dbPath);
            var dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            options.UseSqlite($"Data Source={fullPath}");
        });
        builder.Services.AddSingleton<IPacketStore, EfCorePacketStore>();
        builder.Services.AddSingleton<IRunResolver, RunResolver>();
        builder.Services.AddSingleton<IRunEnvironmentCapturer, RunEnvironmentCapturer>();
        builder.Services.AddSingleton<IProbeService, ProbeService>();

        builder.Services.AddUdpEcho(builder.Configuration);
        builder.Services.AddTcpEcho(builder.Configuration);
        builder.Services.AddTlsEcho(builder.Configuration);
        builder.Services.AddDtlsEcho(builder.Configuration);
        builder.Services.AddHttpMirror(builder.Configuration);
        builder.Services.AddHttpsMirror(builder.Configuration);
    }

    private static (string Name, string? RsaCaPath, string? EccCaPath) ReadCertificateAuthorityConfig(
        IConfiguration configuration)
    {
        var name = configuration.GetValue<string>("Certificates:Authority:Name") ?? "IoT Test Services Test CA";
        var rsa = configuration.GetValue<string>("Certificates:Authority:RsaPublicCertPath");
        var ecc = configuration.GetValue<string>("Certificates:Authority:EccPublicCertPath");
        return (name, rsa, ecc);
    }

    private static void ConfigureRequestPipeline(WebApplication app)
    {
        var requestLogger = app.Services.GetRequiredService<ILogger<Program>>();

        app.Use(async (ctx, next) =>
        {
            var remote = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            requestLogger.LogInformation("HTTP {Method} {Path} from {Remote}", ctx.Request.Method, ctx.Request.Path, remote);

            try
            {
                await next();
                requestLogger.LogInformation("HTTP {Method} {Path} -> {Status}", ctx.Request.Method, ctx.Request.Path, ctx.Response.StatusCode);
            }
            catch (Exception ex)
            {
                requestLogger.LogError(ex, "HTTP pipeline failure for {Path}", ctx.Request.Path);
                throw;
            }
        });

        app.UseStaticFiles();
    }

    private static string ResolveBuildDate() =>
        typeof(Program).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "BuildDate")?.Value ?? "unknown";

    private static Delegate BuildStatusEndpoint() => (
        OpenVpnStatus vpnStatus,
        IOptionsSnapshot<OpenVpnOptions> vpnOptions,
        IOptionsSnapshot<UdpEchoOptions> udp,
        IOptionsSnapshot<TcpEchoOptions> tcp,
        IOptionsSnapshot<TlsEchoOptions> tls,
        IOptionsSnapshot<DtlsEchoOptions> dtls,
        IOptionsSnapshot<HttpMirrorOptions> http,
        IOptionsSnapshot<HttpsMirrorOptions> https) => Results.Json(new
        {
            Status = "running",
            Services = new
            {
                Http = new { http.Value.Port, http.Value.BindAddress, http.Value.Enabled },
                Https = new
                {
                    https.Value.Port,
                    https.Value.BindAddress,
                    https.Value.Enabled,
                    https.Value.RsaCertPath,
                    https.Value.EccCertPath,
                    https.Value.PreferEcc,
                    https.Value.EnableLegacyCiphers
                },
                Udp = new { udp.Value.Port, udp.Value.BindAddress, udp.Value.Enabled },
                Tcp = new { tcp.Value.Port, tcp.Value.BindAddress, tcp.Value.Enabled },
                Tls = new
                {
                    tls.Value.Port,
                    tls.Value.BindAddress,
                    tls.Value.Enabled,
                    tls.Value.RsaCertPath,
                    tls.Value.EccCertPath,
                    tls.Value.PreferEcc,
                    tls.Value.EnableLegacyCiphers
                },
                Dtls = new
                {
                    dtls.Value.Port,
                    dtls.Value.BindAddress,
                    dtls.Value.Enabled,
                    dtls.Value.RsaCertPath,
                    dtls.Value.EccCertPath,
                    dtls.Value.PreferEcc
                }
            },
            Vpn = new
            {
                Status = new
                {
                    vpnStatus.ConfigPresent,
                    vpnStatus.Connected,
                    vpnStatus.VpnIp,
                    vpnStatus.LastExitCode,
                    vpnStatus.State
                },
                Config = new
                {
                    vpnOptions.Value.InterfaceName,
                    vpnOptions.Value.ConnectionAttempts,
                    vpnOptions.Value.ConnectionAttemptDelaySeconds,
                    vpnOptions.Value.InitialDelaySeconds,
                    vpnOptions.Value.ConfigPath,
                    vpnOptions.Value.LogPath
                }
            },
        });

    private static Delegate BuildConfigEndpoint(string caName, string? rsaCaPath, string? eccCaPath) => (
        IOptionsSnapshot<OpenVpnOptions> vpnOptions,
        IOptionsSnapshot<UdpEchoOptions> udp,
        IOptionsSnapshot<TcpEchoOptions> tcp,
        IOptionsSnapshot<TlsEchoOptions> tls,
        IOptionsSnapshot<DtlsEchoOptions> dtls,
        IOptionsSnapshot<HttpMirrorOptions> http,
        IOptionsSnapshot<HttpsMirrorOptions> https) => Results.Content(
            ConfigurationPage.Render(
                vpnOptions.Value, udp.Value, tcp.Value, tls.Value, dtls.Value, http.Value, https.Value,
                caName, rsaCaPath, eccCaPath),
            "text/html");

    private static IResult CertificateAuthorityDownload(string? path, string fallbackName, string label)
    {
        if (string.IsNullOrWhiteSpace(path))
            return Results.Problem($"{label} CA certificate path is not configured.");

        if (!File.Exists(path))
            return Results.Problem($"{label} CA certificate not found at {path}");

        var downloadName = Path.GetFileName(path);
        if (string.IsNullOrEmpty(downloadName))
            downloadName = fallbackName;

        return Results.File(path, "application/x-pem-file", downloadName);
    }

    // Creates EF Core schema then applies additive DDL the model doesn't describe.
    // Idempotent so older databases migrate forward without an EF migration package.
    private static async Task EnsureDatabaseSchemaAsync(WebApplication app)
    {
        using var scope = app.Services.CreateScope();
        var factory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<EchoDbContext>>();
        await using var db = await factory.CreateDbContextAsync();
        await db.Database.EnsureCreatedAsync();
        await db.Database.ExecuteSqlRawAsync("""
CREATE TABLE IF NOT EXISTS failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    service TEXT NOT NULL,
    protocol INTEGER NOT NULL,
    remote_endpoint TEXT NOT NULL,
    stage TEXT NOT NULL,
    error TEXT NOT NULL,
    exception_type TEXT,
    inner_exception_type TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS IX_failures_timestamp_utc ON failures (timestamp_utc);
CREATE INDEX IF NOT EXISTS IX_failures_service ON failures (service);
CREATE INDEX IF NOT EXISTS IX_failures_protocol ON failures (protocol);
""");

        // runs table: explicit DDL so existing databases pick it up.
        await db.Database.ExecuteSqlRawAsync("""
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT,
    started_utc TEXT NOT NULL,
    ended_utc TEXT,
    modem_model TEXT,
    modem_firmware TEXT,
    imei TEXT,
    iccid TEXT,
    operator_mcc TEXT,
    operator_mnc TEXT,
    apn TEXT,
    rat TEXT,
    sim_label TEXT,
    vpn_endpoint TEXT,
    server_build_sha TEXT,
    schema_version TEXT,
    client_bind_remote TEXT,
    client_bind_remote_ip TEXT,
    notes_json TEXT
);
CREATE INDEX IF NOT EXISTS IX_runs_started_utc ON runs (started_utc);
CREATE INDEX IF NOT EXISTS IX_runs_ended_utc ON runs (ended_utc);
CREATE INDEX IF NOT EXISTS IX_runs_client_bind_remote ON runs (client_bind_remote);
CREATE INDEX IF NOT EXISTS IX_runs_client_bind_remote_ip ON runs (client_bind_remote_ip);
""");

        await EnsureColumnAsync(db, "packets", "run_id", "INTEGER");
        await EnsureColumnAsync(db, "tests", "run_id", "INTEGER");
        await EnsureColumnAsync(db, "failures", "run_id", "INTEGER");

        // monotonic timing + payload framing columns
        await EnsureColumnAsync(db, "packets", "recv_monotonic_ns", "INTEGER");
        await EnsureColumnAsync(db, "packets", "service_handle_ns", "INTEGER");
        await EnsureColumnAsync(db, "packets", "client_seq", "INTEGER");
        await EnsureColumnAsync(db, "packets", "client_sent_unix_ns", "INTEGER");

        await db.Database.ExecuteSqlRawAsync("""
CREATE INDEX IF NOT EXISTS IX_packets_run_id ON packets (run_id);
CREATE INDEX IF NOT EXISTS IX_tests_run_id ON tests (run_id);
CREATE INDEX IF NOT EXISTS IX_failures_run_id ON failures (run_id);
""");

        // meta + run_environments
        await db.Database.ExecuteSqlRawAsync("""
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS run_environments (
    run_id INTEGER PRIMARY KEY,
    captured_utc TEXT NOT NULL,
    hostname TEXT,
    os TEXT,
    dotnet_version TEXT,
    server_build TEXT,
    server_assembly_version TEXT,
    schema_version TEXT,
    rsa_cert_fingerprint TEXT,
    ecc_cert_fingerprint TEXT,
    ca_rsa_fingerprint TEXT,
    ca_ecc_fingerprint TEXT,
    vpn_interface TEXT,
    vpn_ipv4 TEXT,
    vpn_connected INTEGER,
    extras_json TEXT
);
""");

        await StampMetaAsync(db);

        // handshake telemetry
        await db.Database.ExecuteSqlRawAsync("""
CREATE TABLE IF NOT EXISTS handshakes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_utc TEXT NOT NULL,
    completed_utc TEXT,
    duration_ms REAL,
    service TEXT NOT NULL,
    protocol INTEGER NOT NULL,
    remote_endpoint TEXT NOT NULL,
    outcome TEXT NOT NULL,
    client_hello_version TEXT,
    offered_cipher_count INTEGER,
    offered_ciphers_json TEXT,
    negotiated_protocol TEXT,
    negotiated_cipher_suite TEXT,
    negotiated_cipher_suite_id INTEGER,
    server_cert_type TEXT,
    legacy_cipher_used INTEGER,
    hello_verify_used INTEGER,
    post_handshake_retransmits INTEGER,
    client_hello_retransmits INTEGER,
    alert_level INTEGER,
    alert_description TEXT,
    failure_detail TEXT,
    run_id INTEGER
);
CREATE INDEX IF NOT EXISTS IX_handshakes_started_utc ON handshakes (started_utc);
CREATE INDEX IF NOT EXISTS IX_handshakes_service ON handshakes (service);
CREATE INDEX IF NOT EXISTS IX_handshakes_protocol ON handshakes (protocol);
CREATE INDEX IF NOT EXISTS IX_handshakes_outcome ON handshakes (outcome);
CREATE INDEX IF NOT EXISTS IX_handshakes_run_id ON handshakes (run_id);
""");

        // per-run aggregates + active probe-send records
        await db.Database.ExecuteSqlRawAsync("""
CREATE TABLE IF NOT EXISTS run_summaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    protocol INTEGER NOT NULL,
    computed_utc TEXT NOT NULL,
    first_packet_utc TEXT,
    last_packet_utc TEXT,
    packets INTEGER NOT NULL,
    sessions INTEGER NOT NULL,
    framed_packets INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    handshakes_success INTEGER NOT NULL,
    handshakes_failed INTEGER NOT NULL,
    handshakes_timeout INTEGER NOT NULL,
    handshake_avg_ms REAL,
    service_handle_avg_ns REAL,
    owd_samples INTEGER NOT NULL,
    owd_ms_avg REAL,
    owd_ms_p50 REAL,
    owd_ms_p95 REAL,
    bytes_total INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS IX_run_summaries_run_protocol ON run_summaries (run_id, protocol);

CREATE TABLE IF NOT EXISTS probe_sends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    batch_id TEXT NOT NULL,
    protocol INTEGER NOT NULL,
    target TEXT NOT NULL,
    sent_utc TEXT NOT NULL,
    sent_monotonic_ns INTEGER,
    sequence INTEGER NOT NULL,
    payload_length INTEGER NOT NULL,
    status TEXT NOT NULL,
    error TEXT
);
CREATE INDEX IF NOT EXISTS IX_probe_sends_run_id ON probe_sends (run_id);
CREATE INDEX IF NOT EXISTS IX_probe_sends_batch_id ON probe_sends (batch_id);
CREATE INDEX IF NOT EXISTS IX_probe_sends_sent_utc ON probe_sends (sent_utc);
""");

        // Convenience VIEW joining run_summaries with run metadata: cross-modem
        // comparison becomes one SELECT, usable from sqlite3, DBeaver, pandas, etc.
        await db.Database.ExecuteSqlRawAsync("""
DROP VIEW IF EXISTS modem_protocol_summary;
CREATE VIEW modem_protocol_summary AS
SELECT r.id                                  AS run_id,
       r.label                               AS run_label,
       r.modem_model,
       r.modem_firmware,
       r.rat,
       r.sim_label,
       CASE WHEN r.operator_mcc IS NULL OR r.operator_mnc IS NULL THEN NULL
            ELSE r.operator_mcc || '-' || r.operator_mnc END AS operator,
       s.protocol,
       s.computed_utc,
       s.first_packet_utc,
       s.last_packet_utc,
       s.packets,
       s.framed_packets,
       s.sessions,
       s.failures,
       s.handshakes_success,
       s.handshakes_failed,
       s.handshakes_timeout,
       s.handshake_avg_ms,
       s.service_handle_avg_ns,
       s.owd_samples,
       s.owd_ms_avg,
       s.owd_ms_p50,
       s.owd_ms_p95,
       s.bytes_total
FROM run_summaries s
JOIN runs r ON r.id = s.run_id;
""");
    }

    // Writes schema_version + migration timestamps to the meta table. Refreshes
    // process_epoch_unix_ns on every boot so recv_monotonic_ns can be rebased to
    // wall clock across restarts. Refuses to start when on-disk schema_version
    // exceeds CurrentSchemaVersion (downgrade protection).
    private static async Task StampMetaAsync(EchoDbContext db)
    {
        var nowUtc = DateTime.UtcNow;
        var build = ResolveBuildDate();

        // Older build writing to a newer-schema DB would drop columns silently.
        // Fail fast with a clear message instead of corrupting rows later.
        var existingSchema = await db.Meta.FirstOrDefaultAsync(m => m.Key == MetaKeys.SchemaVersion);
        if (existingSchema?.Value is { } sv && int.TryParse(sv, out var onDiskVersion)
            && onDiskVersion > CurrentSchemaVersion)
        {
            throw new InvalidOperationException(
                $"Database schema_version is {onDiskVersion} but this server build only " +
                $"supports up to {CurrentSchemaVersion}. Refusing to start to avoid " +
                $"silently losing fields. Upgrade the server, point at a different DB, " +
                $"or wipe and re-create with the older build.");
        }

        var existingFirstInit = await db.Meta.FirstOrDefaultAsync(m => m.Key == MetaKeys.FirstInitializedUtc);
        if (existingFirstInit is null)
        {
            db.Meta.Add(new MetaRecord { Key = MetaKeys.FirstInitializedUtc, Value = nowUtc.ToString("O"), UpdatedUtc = nowUtc });
        }

        await UpsertMeta(db, MetaKeys.SchemaVersion, CurrentSchemaVersion.ToString(), nowUtc);
        await UpsertMeta(db, MetaKeys.LastMigratedUtc, nowUtc.ToString("O"), nowUtc);
        await UpsertMeta(db, MetaKeys.LastMigratedBy, build, nowUtc);

        // Anchor Stopwatch tick 0 to (now - elapsed). Added to any later
        // recv_monotonic_ns this gives approximate wall-clock unix-ns.
        var stopwatchStartedAtUnixNs =
            (nowUtc - DateTime.UnixEpoch).Ticks * 100L
            - MonotonicTime.TicksToNs(System.Diagnostics.Stopwatch.GetTimestamp());
        await UpsertMeta(db, MetaKeys.ProcessEpochUnixNs, stopwatchStartedAtUnixNs.ToString(), nowUtc);

        await db.SaveChangesAsync();
    }

    private static async Task UpsertMeta(EchoDbContext db, string key, string? value, DateTime nowUtc)
    {
        var existing = await db.Meta.FirstOrDefaultAsync(m => m.Key == key);
        if (existing is null)
        {
            db.Meta.Add(new MetaRecord { Key = key, Value = value, UpdatedUtc = nowUtc });
        }
        else
        {
            existing.Value = value;
            existing.UpdatedUtc = nowUtc;
        }
    }

    // SQLite has no "ALTER TABLE ADD COLUMN IF NOT EXISTS"; check pragma_table_info
    // first. table/column/type are caller-supplied constants, never user input, so
    // the EF1002 suppression is safe.
#pragma warning disable EF1002
    private static async Task EnsureColumnAsync(EchoDbContext db, string table, string column, string type)
    {
        var conn = db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open)
            await conn.OpenAsync();

        await using (var check = conn.CreateCommand())
        {
            check.CommandText =
                $"SELECT 1 FROM pragma_table_info('{table}') WHERE name = '{column}' LIMIT 1";
            var exists = await check.ExecuteScalarAsync();
            if (exists is not null) return;
        }

        await db.Database.ExecuteSqlRawAsync($"ALTER TABLE {table} ADD COLUMN {column} {type}");
    }
#pragma warning restore EF1002
}
