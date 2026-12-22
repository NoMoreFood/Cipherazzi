using System.Data.Common;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Cipherazzi.Data;
using Microsoft.Data.Sqlite;
using static LabDatabase;

SQLitePCL.Batteries_V2.Init();
if (args.FirstOrDefault() == "--verify-offline")
{
    var endpointDb = args[1];
    var migrationDb = args[2];
    var outputDir = args[3];
    Directory.CreateDirectory(outputDir);

    // Exercise local retention and destination retirement without contacting a remote server.
    var journal = Path.Combine(outputDir, "delivery.db");
    using (LabDatabase.CopySqlite(endpointDb, journal)) { }
    var target = new DatabaseSource(DatabaseProvider.SqlServer,
        "Server=lab.example;Database=capture;Integrated Security=true");
    await Replication.RegisterAsync(journal, target, default);
    if (!Database.ReadHealth(DatabaseSource.Sqlite(journal), default).Diagnostics.Contains("lab.example"))
        throw new Exception("The delivery backlog was not displayed.");
    using var delivery = DatabaseSource.Sqlite(journal, write: true).OpenValidated(default);
    using var progress = delivery.CreateCommand();
    progress.CommandText = "UPDATE replication_consumers SET updated_us=1";
    progress.ExecuteNonQuery();
    if (!Database.ReadHealth(DatabaseSource.Sqlite(journal), default).Health.Contains("Delivery stalled"))
        throw new Exception("Pending deliveries with no progress should be flagged.");
    using (Replication.LockDestination(journal, target))
    {
        try { Replication.Unregister(journal, target, true, default); throw new Exception("Active relay retired."); }
        catch (IOException) { }
    }
    try { Replication.Unregister(journal, target, false, default); throw new Exception("Pending uploads lost."); }
    catch (InvalidOperationException error) when (error.Message.Contains("--discard-pending")) { }
    Replication.Unregister(journal, target, true, default);
    if (Database.ReadHealth(DatabaseSource.Sqlite(journal), default).Diagnostics.Contains("lab.example"))
        throw new Exception("Retired destination remains registered.");

    await Replication.RegisterAsync(journal, target, default);
    progress.CommandText = "UPDATE replication_consumers SET updated_us=1," +
        "acknowledged_revision=(SELECT revision FROM metadata)";
    progress.ExecuteNonQuery();
    var caughtUp = Database.ReadHealth(DatabaseSource.Sqlite(journal), default);
    if (caughtUp.Health.Contains("Delivery stalled") || !caughtUp.Diagnostics.Contains("Caught up"))
        throw new Exception("An idle destination without pending deliveries was marked stalled.");
    Replication.Unregister(journal, target, false, default);

    // Filter the replay through the same queries and property expansion as the Viewer.
    var transports = Path.Combine(outputDir, "transports", "transports.db");
    if (File.Exists(transports))
    {
        var source = DatabaseSource.Sqlite(transports);
        foreach (var (name, category) in new[]
        {
            ("SSH 1.x", "SSH 1.x Negotiation"), ("Google QUIC", "Google QUIC Client Hello"),
            ("SCTP", "SCTP Association"), ("RDP-UDP", "RDP-UDP Negotiation"), ("PPTP", "PPTP Tunnel"),
            ("L2TP", "L2TP Tunnel"), ("MACsec", "MACsec Security Tag"), ("QUIC Drafts", "QUIC"),
            ("SMB over QUIC", "SMB over QUIC")
        })
        {
            var rows = Database.Read(source, new("", name, false, PageCursor.Newest), default).Rows;
            if (rows.Count == 0 || rows.Any(row => !row.Properties.Any(property => property.Category == category)) ||
                name == "QUIC Drafts" && (rows.Count != 8 || rows.Any(row =>
                    !row.Value("QuicVersion").StartsWith("Draft ", StringComparison.Ordinal))) ||
                name == "SMB over QUIC" && rows.Count != 9)
                throw new Exception($"The Viewer did not identify the expected {name} evidence.");
        }
    }

    // Evaluate both key types on the collector's replay, including configured first use and approved rotations.
    var identity = Path.Combine(outputDir, "identity", "identity.db");
    if (File.Exists(identity))
    {
        var changes = new CryptoPolicy
        {
            Name = "Changes", Protocol = PolicyProtocol.Identity, ExpiryWarningDays = 0, FlagIssuerChanges = false
        };
        var first = changes.Clone();
        first.Name = "First";
        first.FlagKeyChanges = false;
        first.FlagFirstKey = true;
        var issuer = changes.Clone();
        issuer.Name = "Issuer";
        issuer.FlagKeyChanges = false;
        issuer.FlagIssuerChanges = true;
        var expiry = changes.Clone();
        expiry.Name = "Expiration";
        expiry.FlagKeyChanges = false;
        expiry.ExpiryWarningDays = 36500;
        var expected = changes.Clone();
        expected.Name = "Rotation";
        using var db = new SqliteConnection($"Data Source={identity};Mode=ReadOnly");
        db.Open();
        using var keys = db.CreateCommand();
        keys.CommandText = "SELECT group_concat(DISTINCT json_extract(crypto_json,'$.server_identity.key_sha256')) " +
            "FROM connections";
        expected.ExpectedServerKeys = (string)keys.ExecuteScalar()!;
        var report = PqcInsights.Read(DatabaseSource.Sqlite(identity), new("", "", false, PageCursor.Newest),
            0, long.MaxValue, "Client application", [changes, first, issuer, expiry, expected], default);
        if (report.Total != 4 || report.PolicyObservations != 8 ||
            !report.Policies.Select(rule => rule.Violations).SequenceEqual([2L, 4L, 1L, 4L, 0L]) ||
            report.Policies[^1].Pass != 8)
            throw new InvalidDataException("Unexpected TLS or SSH server identity results.");
    }

    // The native importer supplies a standalone endpoint report without inventing TLS readiness observations.
    var vpn = Path.Combine(outputDir, "vpn.db");
    if (File.Exists(vpn))
    {
        var rule = new CryptoPolicy
        {
            Protocol = PolicyProtocol.OpenVpn, RequireVpnAuthentication = true,
            AllowedVpnCiphers = "AES-256-GCM", MinimumVpnKeyBits = 256, AllowedVpnKeyExchanges = "X25519"
        };
        var assessment = PqcInsights.Read(DatabaseSource.Sqlite(vpn), new("", "", false, PageCursor.Newest),
            0, long.MaxValue, "Client application", [rule], CancellationToken.None, includeReadiness: false);
        if (assessment.Policies.Single().Pass != 1 || assessment.Total != 0)
            throw new InvalidDataException("VPN endpoint evidence was lost or attributed to a TLS connection.");
    }
    await EndpointFeatures.RunAsync([endpointDb, Path.Combine(outputDir, "endpoint-features"), "--local"]);
    ProtocolPolicies.Run([endpointDb, Path.Combine(outputDir, "protocol-policies")]);
    await ProtocolRecovery.RunAsync([migrationDb, Path.Combine(outputDir, "protocol-recovery")]);
    await AdversarialData.RunAsync([endpointDb, Path.Combine(outputDir, "adversarial-data")]);
    await CertificateRecovery.RunAsync([migrationDb, Path.Combine(outputDir, "certificate-recovery")]);
    MigrationFeatures.Run([migrationDb, Path.Combine(outputDir, "migration-features")]);
    await Investigation.RunAsync([migrationDb, Path.Combine(outputDir, "investigation")]);
    ReportRecovery.Run([migrationDb, Path.Combine(outputDir, "report-recovery")]);
    await EndpointRecovery.RunAsync([migrationDb, Path.Combine(outputDir, "endpoint-recovery")]);
    await SqliteStress.RunAsync([migrationDb, Path.Combine(outputDir, "sqlite-stress")]);
    Console.WriteLine("All offline database checks passed.");
    return;
}
if (args.FirstOrDefault() == "--protocol-recovery")
{
    await ProtocolRecovery.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--certificate-metadata")
{
    await CertificateRecovery.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--endpoint-recovery")
{
    await EndpointRecovery.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--report-recovery")
{
    ReportRecovery.Run(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--investigation")
{
    await Investigation.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--protocol-policies")
{
    ProtocolPolicies.Run(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--vpn-evidence")
{
    await ProtocolPolicies.VerifyVpnAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--endpoint-evidence")
{
    await EndpointFeatures.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--retention")
{
    await RetentionFeatures.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--data-stress")
{
    await AdversarialData.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--migration-remote")
{
    await MigrationRemote.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--migration")
{
    MigrationFeatures.Run(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--sqlite-stress")
{
    await SqliteStress.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--stress")
{
    await StressConnectivity.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--advanced")
{
    await AdvancedConnectivity.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--pqc")
{
    await PqcConnectivity.RunAsync(args[1..]);
    return;
}
if (args.FirstOrDefault() == "--connectivity")
{
    await PackagedConnectivity.RunAsync(args[1..]);
    return;
}
var directory = Path.GetFullPath(args[1]);
Directory.CreateDirectory(directory);
var path = Path.Combine(directory, "replication.db");
var prefix = Guid.NewGuid().ToString("N");
using (var destination = LabDatabase.CopySqlite(args[0], path))
{
    using var command = destination.CreateCommand();
    command.CommandText = """
        PRAGMA foreign_keys=OFF;
        BEGIN IMMEDIATE;
        UPDATE metadata SET database_id=lower(hex(randomblob(16)));
        UPDATE capture_sessions SET id=@prefix||id;
        UPDATE connections SET run_id=@prefix||run_id;
        UPDATE connection_certificates SET run_id=@prefix||run_id;
        UPDATE endpoint_events SET run_id=@prefix||run_id;
        COMMIT;
        """;
    command.Parameters.AddWithValue("@prefix", prefix);
    command.ExecuteNonQuery();
}
var local = DatabaseSource.Sqlite(path);
var targets = new[]
{
    DatabaseSource.FromEnvironment("sqlserver", "CIPHERAZZI_SQLSERVER"),
    DatabaseSource.FromEnvironment("postgresql", "CIPHERAZZI_POSTGRESQL")
};
var results = new List<object>();
using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(5));

// New databases isolate schema and binary certificate checks from earlier lab captures.
if (args.Contains("--fresh"))
{
    for (var index = 0; index < targets.Length; ++index)
    {
        var target = targets[index];
        var name = "CipherazziCrypto_" + Guid.NewGuid().ToString("N")[..10];
        targets[index] = LabDatabase.CreateServerDatabase(target, name);
        await Replication.InitializeAsync(targets[index], deadline.Token);
        var query = new Query("", "", false, PageCursor.Newest);
        var previous = Database.Read(targets[index], query, deadline.Token);
        await Replication.InitializeAsync(targets[index], deadline.Token);
        Require(Database.ReadStamp(targets[index], deadline.Token) == previous.Stamp,
            "Reinitializing the relay changed the journal's identity.");
        LabDatabase.DropServerDatabase(targets[index]);
        targets[index] = LabDatabase.CreateServerDatabase(target, name);
        await Replication.InitializeAsync(targets[index], deadline.Token);
        var replacement = Database.ReadIfChanged(targets[index], query, deadline.Token, previous.Stamp,
            previousPage: previous);
        Require(replacement is not null && replacement.Stamp.Revision == previous.Stamp.Revision &&
            replacement.Stamp.Identity != previous.Stamp.Identity, "Live polling missed a replacement database.");
        ConnectionCredentials.Save(Path.Combine(directory, target.Provider + ".credential"), targets[index]);
    }
}

if (args.Length > 3)
{
    using var writer = new SqliteConnection($"Data Source={path}");
    writer.Open();
    using var command = writer.CreateCommand();
    command.CommandText = "ATTACH DATABASE @crypto AS crypto";
    command.Parameters.AddWithValue("@crypto", args[3]);
    command.ExecuteNonQuery();
    command.CommandText = """
        BEGIN IMMEDIATE;
        UPDATE metadata SET revision=revision+1;
        INSERT INTO certificates SELECT sha256,metadata_json,der,
            (SELECT revision FROM metadata) FROM crypto.certificates;
        INSERT INTO connection_certificates SELECT run_id,flow_id,'server',0,
            (SELECT sha256 FROM certificates LIMIT 1),(SELECT revision FROM metadata)
            FROM connections ORDER BY id LIMIT 1;
        INSERT INTO endpoint_events SELECT 'lab-endpoint',id,started_us,'Java Flight Recorder','jdk.TLSHandshake',
            'Endpoint reported TLS handshake',1234,'telemetry.test',443,'TLSv1.3','TLS_AES_256_GCM_SHA384','fixture',
            '{"source":"replication test"}',(SELECT revision FROM metadata) FROM capture_sessions LIMIT 1;
        UPDATE certificates SET change_revision=1;
        UPDATE connection_certificates SET change_revision=1;
        UPDATE connections SET change_revision=(SELECT revision FROM metadata)
            WHERE id=(SELECT min(id) FROM connections);
        COMMIT;
        """;
    command.ExecuteNonQuery();
}

async Task CatchUp(DatabaseSource target)
{
    while ((await Replication.SyncAsync(path, target, deadline.Token)).More) { }
}

string Fingerprint(DatabaseSource source)
{
    using var connection = source.CreateConnection();
    connection.Open();
    using var command = connection.CreateCommand();
    command.CommandText = $"SELECT * FROM {source.Prefix}connections WHERE run_id LIKE @prefix " +
        "ORDER BY run_id,flow_id";
    DatabaseSource.AddParameter(command, "@prefix", prefix + "%");
    using var reader = command.ExecuteReader();
    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    var columns = LabDatabase.ReplicatedFields(reader, "connections");
    while (reader.Read())
        hash.AppendData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(columns.Select(index =>
            reader.IsDBNull(index) ? null : Convert.ToString(reader[index],
                System.Globalization.CultureInfo.InvariantCulture)))));
    return Convert.ToHexString(hash.GetHashAndReset());
}

foreach (var target in targets)
{
    await Replication.InitializeAsync(target, deadline.Token);
    var watch = Stopwatch.StartNew();
    await CatchUp(target);
    var seconds = watch.Elapsed.TotalSeconds;
    Require(Fingerprint(local) == Fingerprint(target), "The initial copy changed observation data.");
    Console.WriteLine($"{target.Provider}: initial replication completed in {seconds:F3}s.");
    var empty = await Replication.SyncAsync(path, target, deadline.Token);
    Require(empty.Connections == 0 && !empty.More, "An idle reconnect duplicated data.");
    var page = Database.Read(target, new Query("", "TLS 1.3", false, PageCursor.Newest), deadline.Token);
    Require(page.Rows.Count == 250 && page.HasMore, "Server-side paging failed.");
    Require(page.Rows.All(row => row.Value("Computer") == Environment.MachineName),
        "The collector computer did not reach the viewer.");
    var last = page.Rows[^1];
    var older = Database.Read(target, new Query("", "TLS 1.3", false, new PageCursor(last.FirstUs, last.Id)),
        deadline.Token);
    Require(!page.Rows.Select(row => row.Id).Intersect(older.Rows.Select(row => row.Id)).Any(), "Pages overlap.");
    foreach (var dimension in Insights.Dimensions.Keys)
    {
        Console.WriteLine($"Reading {target.Provider} analytics: {dimension}.");
        var summary = Insights.ReadAnalytics(target, new Query("", "TLS 1.3", false, PageCursor.Newest),
            0, dimension, 20, deadline.Token);
        Require(summary.Total == 20000 && summary.Timeline.Sum(point => point.Count) == 20000,
            "Analytics did not query the complete scope.");
    }
    if (args.Length > 3)
    {
        using var original = local.CreateConnection();
        using var copy = target.CreateConnection();
        original.Open();
        copy.Open();
        using var a = original.CreateCommand();
        using var b = copy.CreateCommand();

        // Match every certificate by fingerprint independently of each provider's storage order.
        a.CommandText = "SELECT sha256,der FROM certificates ORDER BY sha256";
        b.CommandText = "SELECT sha256,der FROM cipherazzi.certificates ORDER BY sha256";
        using (var expected = a.ExecuteReader())
        using (var actual = b.ExecuteReader())
        {
            Require(expected.HasRows, "The certificate fixture is empty.");
            while (expected.Read())
                Require(actual.Read() && expected.GetString(0) == actual.GetString(0) &&
                    ((byte[])expected[1]).AsSpan().SequenceEqual((byte[])actual[1]),
                    "A replicated certificate is missing or its DER bytes changed.");
            Require(!actual.Read(), "Unexpected certificates were replicated.");
        }
        a.CommandText = "SELECT sha256 FROM connection_certificates";
        b.CommandText = "SELECT sha256 FROM cipherazzi.connection_certificates";
        using (var links = b.ExecuteReader())
            Require(links.Read() && links.GetString(0) == (string?)a.ExecuteScalar() && !links.Read(),
                "Replication changed the certificate link.");
        Require(Insights.ReadEvents(target, new Query("telemetry", "", false, PageCursor.Newest), long.MaxValue,
            "\uffff", 0, deadline.Token).Rows.Count == 1,
            "Endpoint telemetry was not replicated.");
    }
    results.Add(new { provider = target.Provider.ToString(), initial_seconds = seconds, rows = 20000 });
}

// Update existing rows after initial publication, including nulls, Unicode, and LIKE metacharacters.
using (var writer = new SqliteConnection($"Data Source={path}"))
{
    writer.Open();
    using var command = writer.CreateCommand();
    command.CommandText = """
        BEGIN IMMEDIATE;
        UPDATE metadata SET revision=revision+1;
        UPDATE connections SET source_process='java-Δ%_[.exe',source_pid=2147483000,source_path='C:\Δ\java.exe',
            source_account='sam-Δ%_[',source_account_domain='LAB',source_account_sid='S-1-5-21-1-2-3-1001',
            destination_account='service-Ω',destination_account_domain='SERVER',
            destination_account_sid='S-1-5-21-4-5-6-1002',
            detail='Late attribution',crypto_json=json_set(crypto_json,'$.http_host','東京-Δ-🔒.test',
                '$.server_identity',json('{"key_status":"Changed"}')),
            http_host='東京-Δ-🔒.test',change_revision=(SELECT revision FROM metadata)
            WHERE id IN(SELECT id FROM connections ORDER BY id LIMIT 10);
        COMMIT;
        """;
    command.ExecuteNonQuery();
}

// A late identity must be assessed once alongside all other TLS profiles.
PqcSnapshot Mixed(DatabaseSource source) => PqcInsights.Read(source, new Query("", "", false, PageCursor.Newest),
    0, long.MaxValue, "Client application", [new CryptoPolicy { Protocol = PolicyProtocol.Identity }], deadline.Token);
var expectedMixed = Mixed(local);
foreach (var target in targets)
{
    // Two replicas racing the same cursor must not regress rows or create duplicate observations.
    await Task.WhenAll(CatchUp(target), CatchUp(target));
    Require(Fingerprint(local) == Fingerprint(target), "Late updates or concurrent replicas corrupted data.");
    var matching = Database.Read(target, new Query("Δ%_[", "", false, PageCursor.Newest), deadline.Token);
    Require(matching.Rows.Count == 10, "Literal wildcard or Unicode search failed.");
    var hosts = Database.Read(target, new Query("東京-Δ-🔒", "", false, PageCursor.Newest), deadline.Token);
    Require(hosts.Rows.Count == 10, "Replicated Unicode HTTP evidence was lost.");

    var mixed = Mixed(target);
    Require(mixed.Policies.Single().Applicable == expectedMixed.Policies.Single().Applicable &&
        mixed.Policies.Single().Applicable >= 10 && mixed.Total == expectedMixed.Total,
        "Late identity evidence was skipped or counted twice.");

    var accounts = Database.Read(target, new Query("LAB\\sam-Δ%_[", "", false, PageCursor.Newest), deadline.Token);
    Require(accounts.Rows.Count == 10 && accounts.Rows.All(row => row.Value("ClientOwner") == "LAB\\sam-Δ%_[" &&
        row.Value("ServerOwner") == "SERVER\\service-Ω" && row.Value("ClientSid") == "S-1-5-21-1-2-3-1001" &&
        row.Value("ServerSid") == "S-1-5-21-4-5-6-1002"), "Process accounts did not reach the viewer or search.");
    var owners = Insights.ReadAnalytics(target, new Query("LAB\\sam-Δ%_[", "", false, PageCursor.Newest),
        0, "Client owner", 20, deadline.Token);
    Require(owners.Total == 10 && owners.Breakdown.Single().Name == "LAB\\sam-Δ%_[",
        "Account analytics did not preserve the qualified account name.");
    Require(Database.ReadIfChanged(target, new Query("", "", false, PageCursor.Newest), deadline.Token,
        matching.Stamp) is null, "An unchanged journal was reread.");
}
File.WriteAllText(Path.Combine(directory, "results.json"), JsonSerializer.Serialize(new
{
    results,
    exact_data_roundtrip = true,
    concurrent_resume = true,
    late_updates = true,
    literal_search = true,
    paging = true,
    source = path,
    analytics = true,
    certificate_der_and_links = args.Length > 3,
    endpoint_events = args.Length > 3,
    process_accounts = true,
    collector_computer = true
}, new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine("SQL Server and PostgreSQL: exact data, late updates, concurrent resume, search, and paging passed.");
