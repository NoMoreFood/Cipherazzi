using System.Data.Common;

namespace Cipherazzi.Data;

public sealed record ConnectionRow(
    long Id, long FirstUs, string Time, string Source, string Destination, string Tls,
    string Cipher, string Sni, string Process, string State)
{
    private Dictionary<string, string> summary = [];
    internal Lazy<Dictionary<string, string>>? ExpandedValues { get; init; }
    public Dictionary<string, string> Values
    {
        get => ExpandedValues?.Value ?? summary;
        init { summary = value; ExpandedValues = null; }
    }
    private Lazy<List<ObservationProperty>> properties = new(() => []);
    public List<ObservationProperty> Properties
    {
        get => properties.Value;
        init => properties = new(() => value);
    }
    public Func<List<ObservationProperty>> PropertyFactory { init => properties = new(value); }
    public string[] Certificates { get; init; } = [];
    public (string Run, string Flow) Identity => (Value("Run"), Value("Flow"));
    public string Value(string name) => ExpandedValues is { IsValueCreated: false } &&
        summary.TryGetValue(name, out var common) ? common : Values.GetValueOrDefault(name, "");

    // Keep optional columns lazy during live grid refreshes.
    public string Display(string name)
    {
        var column = ColumnDefinitions.ByName[name];
        var values = ExpandedValues is { IsValueCreated: false } && summary.ContainsKey(name) ? summary : Values;
        return column.AppliesTo(values) ? column.Display(values) : EvidenceLabels.NotApplicable;
    }
}

public sealed record PageCursor(long Time, long Id)
{
    public static PageCursor Newest { get; } = new(long.MaxValue, long.MaxValue);
}

public sealed record Snapshot(List<ConnectionRow> Rows, bool HasMore, string Health, string Diagnostics,
    (string Identity, long Revision) Stamp)
{
    internal FindingPolicy? Policy { get; init; }
}

public sealed record CaptureHealth(string Health, string Diagnostics);

public static class Database
{
    public const int PageSize = 250;
    public const int MinimumPageSize = 50;
    public const int MaximumPageSize = 2000;
    public const long HeartbeatStaleMilliseconds = 10000;

    // Queries fetch one extra row so the viewer can offer another page without counting the full result.
    internal static bool TrimPage<T>(List<T> rows, int pageSize)
    {
        if (rows.Count <= pageSize)
            return false;
        rows.RemoveAt(pageSize);
        return true;
    }

    internal static DbCommand CreateCommand(this DbConnection connection, DbTransaction? transaction)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        return command;
    }

    internal static DbCommand ReadCommand(this DbConnection connection, int timeoutSeconds,
        DbTransaction? transaction = null)
    {
        var command = connection.CreateCommand(transaction);
        command.CommandTimeout = timeoutSeconds;
        return command;
    }

    // Background queries use the asynchronous provider APIs to support cancellation during blocking reads.
    internal static DbDataReader ExecuteReader(this DbCommand command, CancellationToken cancellation) =>
        command.ExecuteReaderAsync(cancellation).GetAwaiter().GetResult();

    internal static bool Read(this DbDataReader reader, CancellationToken cancellation) =>
        reader.ReadAsync(cancellation).GetAwaiter().GetResult();

    internal static object? ExecuteScalar(this DbCommand command, CancellationToken cancellation) =>
        command.ExecuteScalarAsync(cancellation).GetAwaiter().GetResult();

    internal static int ExecuteNonQuery(this DbCommand command, CancellationToken cancellation) =>
        command.ExecuteNonQueryAsync(cancellation).GetAwaiter().GetResult();

    internal static void Commit(this DbTransaction transaction, CancellationToken cancellation) =>
        transaction.CommitAsync(cancellation).GetAwaiter().GetResult();

    public static (string Identity, long Revision) ReadStamp(DatabaseSource source, CancellationToken cancellation)
    {
        using var connection = source.OpenValidated(cancellation);
        return ReadStamp(source, connection, null, cancellation);
    }

    // Compares the journal stamp and reads changed data on one validated connection; an unchanged stamp runs only
    // the optional lightweight read.
    public static ((string Identity, long Revision) Stamp, bool Changed, T? Result) ReadIfChanged<T>(
        DatabaseSource source, (string Identity, long Revision)? knownStamp, CancellationToken cancellation,
        Func<DbConnection, T> read, Func<DbConnection, T>? unchanged = null) where T : class
    {
        using var connection = source.OpenValidated(cancellation);
        var stamp = ReadStamp(source, connection, null, cancellation);
        if (stamp == knownStamp)
            return (stamp, false, unchanged?.Invoke(connection));
        return (stamp, true, read(connection));
    }

    internal static (string Identity, long Revision) ReadStamp(DatabaseSource source, DbConnection connection,
        DbTransaction? transaction, CancellationToken cancellation)
    {
        using var command = connection.ReadCommand(source.QuickTimeoutSeconds, transaction);
        command.CommandText = $"SELECT database_id,observation_revision FROM {source.Prefix}metadata WHERE id=1";
        using var registration = cancellation.Register(command.Cancel);
        using var reader = command.ExecuteReader(cancellation);
        if (!reader.Read(cancellation))
            throw new InvalidDataException("Journal revision is unavailable.");
        return (reader.GetValue(0).ToString()!, reader.GetInt64(1));
    }

    public static Snapshot Read(string path, Query query, CancellationToken cancellation,
        FindingPolicy? policy = null) =>
        Read(DatabaseSource.Sqlite(path), query, cancellation, policy);

    public static Snapshot Read(DatabaseSource source, Query query, CancellationToken cancellation,
        FindingPolicy? policy = null)
        => ReadIfChanged(source, query, cancellation, null, policy)!;

    public static Snapshot? ReadIfChanged(DatabaseSource source, Query query, CancellationToken cancellation,
        (string Identity, long Revision)? knownStamp, FindingPolicy? policy = null, Snapshot? previousPage = null)
    {
        // Each background read is bounded, cancellable, and releases its connection promptly.
        using var connection = source.OpenValidated(cancellation);
        var stamp = ReadStamp(source, connection, null, cancellation);
        if (stamp == knownStamp && (previousPage is null || previousPage.Policy == policy))
            return null;

        var filtered = query.Search.Length > 0 || query.HasAdvancedFilters || query.SelectedPath is not null ||
            query.Protocol.Length > 0 || query.Incomplete || !query.IncludeHttp || !query.IncludeLoopback;
        using var command = connection.ReadCommand(filtered && source.Provider != DatabaseProvider.Sqlite ?
            DatabaseSource.RemoteQueryTimeoutSeconds : source.QuickTimeoutSeconds);
        var where = ObservationSql.Where(source, query, command);
        var cursor = source.Provider == DatabaseProvider.SqlServer ?
            "c.first_us<=@time AND (c.first_us<@time OR c.id<@id)" : "(c.first_us,c.id)<(@time,@id)";
        command.CommandText = $"""
            SELECT {source.SelectTop(query.PageSize + 1)}
                c.*,s.computer_name,{ObservationSql.SourceProcess} AS source_process_name,
                {ObservationSql.DestinationProcess} AS destination_process_name
            FROM {source.Prefix}connections c JOIN {source.Prefix}capture_sessions s ON s.id=c.run_id
            WHERE {cursor} AND {where}
            ORDER BY c.first_us DESC,c.id DESC
            {source.Limit(query.PageSize + 1)}
            """;
        DatabaseSource.AddParameter(command, "@time", query.Before.Time);
        DatabaseSource.AddParameter(command, "@id", query.Before.Id);
        using var registration = cancellation.Register(command.Cancel);

        // A live page can retain observations whose last write predates its revision.
        var previous = previousPage is not null && previousPage.Stamp == knownStamp &&
            previousPage.Stamp.Identity == stamp.Identity && previousPage.Stamp.Revision < stamp.Revision &&
            previousPage.Policy == policy ? previousPage.Rows.ToDictionary(row => row.Id) : null;
        var rows = new List<ConnectionRow>(query.PageSize);
        var fields = new ObservationDetails.FieldIndex();
        var findings = policy ?? new FindingPolicy();
        var hasMore = false;
        using (var reader = command.ExecuteReader(cancellation))
        {
            var idColumn = reader.GetOrdinal("id");
            var revisionColumn = reader.GetOrdinal("change_revision");
            while (reader.Read(cancellation))
            {
                cancellation.ThrowIfCancellationRequested();
                if (rows.Count == query.PageSize)
                {
                    hasMore = true;
                    break;
                }
                string Text(string name) => reader[name].ToString()!;
                long Number(string name) => Convert.ToInt64(reader[name]);
                var id = reader.GetInt64(idColumn);
                if (previous is not null && reader.GetInt64(revisionColumn) <= previousPage!.Stamp.Revision &&
                    previous.TryGetValue(id, out var cached) && cached.Value("Computer") == Text("computer_name"))
                {
                    rows.Add(cached);
                    continue;
                }
                var family = Number("ip_version");
                string Address(string name) => family == 0 ? Text(name + "_address") :
                    (family == 6 ? "[" + Text(name + "_address") + "]" : Text(name + "_address")) +
                    ":" + Text(name + "_port");
                string Owner(string side)
                {
                    var pid = Text(side + "_pid");
                    if (pid.Length == 0)
                        return "";
                    var name = Text(side + "_process_name");
                    return (name.Length == 0 ? "Unknown Process" : name) + " (" + pid + ")";
                }
                var sourceOwner = Owner("source");
                var destinationOwner = Owner("destination");
                var process = sourceOwner.Length == 0 ? destinationOwner : destinationOwner.Length == 0 ? sourceOwner :
                    sourceOwner + " / " + destinationOwner;
                var firstUs = Number("first_us");
                var time = DatabaseSource.FromUnixMicroseconds(firstUs).ToLocalTime();
                var tls = Text("tls_name");
                var sni = Text("sni");
                var ech = Number("ech_offered") != 0;
                var state = Text("state") switch
                {
                    "hellos_observed" => "ClientHello + ServerHello",
                    "server_hello_only" => "ServerHello",
                    "retry_only" => "HelloRetryRequest",
                    "dtls_cookie_only" => "HelloVerifyRequest",
                    "client_hello_only" => "ClientHello",
                    "ssh_identification" => "SSH Identification",
                    "ssh1_public_key" => "SSH 1.x Public Keys",
                    "ssh1_cipher_selection" => "SSH 1.x Cipher Selection",
                    "gquic_client_hello" => "Google QUIC Client Hello",
                    "sctp_observed" => "SCTP Association",
                    "rdp_udp_negotiation" => "RDP-UDP Negotiation",
                    "pptp_observed" => "PPTP Message",
                    "l2tp_observed" => "L2TP Message",
                    "macsec_observed" => "MACsec Frame",
                    "ssh_kex_offers" => "SSH Algorithm Offers",
                    "ssh_kex_selection" => "SSH Algorithm Selection",
                    "ssh_newkeys_observed" => "SSH NEWKEYS Observed",
                    "ssh_no_common_algorithm" => "SSH Has No Common Algorithm",
                    "wireguard_initiation" => "WireGuard Initiation",
                    "wireguard_response" => "WireGuard Response",
                    "wireguard_cookie_reply" => "WireGuard Cookie Reply",
                    "ike_sa_offers" => "IKEv2 SA Offers",
                    "ike_sa_selection" => "IKEv2 SA Selection",
                    "openvpn_control" => "OpenVPN Control",
                    "openvpn_tls_client_hello" => "OpenVPN ClientHello",
                    "openvpn_tls_hellos" => "OpenVPN TLS Hellos",
                    "smb_negotiation" => "SMB Negotiation",
                    "smb_authentication" => "SMB Authentication",
                    "smb_rpc_bind" => "SMB Pipe RPC Bind",
                    "smb_signed_message" => "SMB Signed Message",
                    "smb_rdma_signed_payload" => "SMB RDMA Signed Payload",
                    "smb_compressed_transform" => "SMB Compressed Message",
                    "smb_encrypted_transform" => "SMB Encrypted Message",
                    "rdp_negotiation" => "RDP Negotiation",
                    "rdp_security_exchange" => "RDP Security Exchange",
                    "ldap_datagram" => "LDAP Datagram",
                    "winrm_envelope" => "WinRM Encrypted Envelope",
                    "http_authentication" => "HTTP Authentication",
                    "http_observed" => "HTTP — Unencrypted",
                    "http_tunnel" => "HTTP CONNECT Tunnel",
                    "application_startup" => "Application Startup",
                    "dns_observed" => "DNS Message",
                    "radius_observed" => "RADIUS Message",
                    "eapol_observed" => "802.1X EAPOL Frame",
                    "snmp_observed" => "SNMP Message",
                    "stun_observed" => "STUN Message",
                    "turn_observed" => "TURN Control Message",
                    "eap_tls_observed" => "RADIUS EAP-TLS",
                    "database_negotiation" => "Database Negotiation",
                    "ipsec_headers_observed" => "IPsec Headers Observed",
                    "rpc_bind" => "DCE/RPC Bind",
                    "starttls_negotiation" => "TLS Upgrade Negotiation",
                    "cleartext_login" => "Cleartext Login",
                    "ikev1_sa_offers" => "IKEv1 SA Offers",
                    "ikev1_sa_selection" => "IKEv1 SA Selection",
                    "ikev1_key_exchange" => "IKEv1 Key Exchange",
                    "ikev1_auth_payload" => "IKEv1 Authentication Payload",
                    "ikev1_protected_exchange" => "IKEv1 Protected Exchange",
                    "ikev1_quick_mode" => "IKEv1 Quick Mode",
                    "tds_prelogin" => "TDS PRELOGIN",
                    "tds_authentication" => "TDS Authentication",
                    "tds_framing" => "TDS Framing",
                    "kerberos_request" => "Kerberos Request",
                    "kerberos_reply" => "Kerberos Reply",
                    "kerberos_error" => "Kerberos Error",
                    "ldap_bind_request" => "LDAP Bind Request",
                    "ldap_bind_response" => "LDAP Bind Response",
                    "ldap_starttls" => "LDAP StartTLS",
                    "possible_encryption" => "Possible Encryption",
                    _ => Text("state")
                };
                var row = new ConnectionRow(id, firstUs, time.ToString("HH:mm:ss.fff"),
                    Address("source"), Address("destination"), Display(tls), Display(Text("cipher_name")),
                    sni.Length == 0 ? "" : sni + (ech ? " [ECH]" : ""),
                    process.Length == 0 ? "Unattributed" : process, state);
                rows.Add(ObservationDetails.Enrich(row, Text, findings, fields));
            }
        }

        var health = ReadHealth(source, connection, cancellation);
        return new Snapshot(rows, hasMore, health.Health, health.Diagnostics, stamp) { Policy = policy };
    }

    public static CaptureHealth ReadHealth(DatabaseSource source, CancellationToken cancellation)
    {
        using var connection = source.OpenValidated(cancellation);
        return ReadHealth(source, connection, cancellation);
    }

    private static CaptureHealth ReadHealth(DatabaseSource source, DbConnection connection,
        CancellationToken cancellation)
    {
        // Report the latest session's heartbeat so a crashed collector cannot appear live indefinitely.
        using var healthCommand = connection.ReadCommand(source.QuickTimeoutSeconds);
        healthCommand.CommandText = $"SELECT {source.SelectTop(1)}* " +
            $"FROM {source.Prefix}capture_sessions ORDER BY started_us DESC {source.Limit(1)}";
        var health = "No Capture Sessions";
        var diagnostics = "No capture health data is available.";
        using (var healthRegistration = cancellation.Register(healthCommand.Cancel))
        using (var healthReader = healthCommand.ExecuteReader(cancellation))
        {
            if (healthReader.Read(cancellation))
            {
                string Text(string name) => healthReader[name].ToString()!;
                long Number(string name) => Convert.ToInt64(healthReader[name]);
                var age = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() -
                    Number("updated_us") / DatabaseSource.MicrosecondsPerMillisecond;
                var status = Text("status");
                if (status == "running" && age > HeartbeatStaleMilliseconds)
                    status = "No Recent Heartbeat";
                else if (status.Length > 0)
                    status = char.ToUpperInvariant(status[0]) + status[1..];
                var lost = Number("capture_lost") + Number("queue_lost") + Number("storage_lost") +
                    Number("process_events_lost") + Number("telemetry_lost");
                health = $"Latest Session: {status}  •  {Number("packets"):N0} Packets  •  " +
                    $"{lost:N0} Losses / Source Errors";
                diagnostics = $"""
                    Source: {Text("source")}
                    Process Attribution: {Text("process_status")}
                    Status: {status}
                    Packets Processed: {Number("packets"):N0}    •    Bytes: {Number("bytes"):N0}
                    Capture Losses: {Number("capture_lost"):N0}
                    Packet Queue Losses: {Number("queue_lost"):N0}
                    Database Queue Losses: {Number("storage_lost"):N0}
                    Truncated Packets: {Number("truncated"):N0}
                    Malformed Packets / Handshakes: {Number("malformed"):N0}
                    IP Fragment Packets: {Number("fragments"):N0}
                    Unsupported Packets / Capture Layers: {Number("unsupported"):N0}
                    Flow Admission Limit: {Number("flow_limit"):N0}
                    Reassembly / Inspection Limits: {Number("reassembly_limit"):N0}
                    Process Event Loss / Lookup Errors: {Number("process_events_lost"):N0}
                    Endpoint Telemetry Losses / Source Errors: {Number("telemetry_lost"):N0}
                    Active Tracked Flows: {Number("active_flows"):N0}
                    Buffered Protocol Inspection Data: {
                        Number("buffered_bytes") / DatabaseSource.BytesPerMebibyte:N1} MiB
                    """;
            }
        }
        if (source.Provider == DatabaseProvider.Sqlite)
        {
            using var retention = connection.ReadCommand(DatabaseSource.SqliteTimeoutSeconds);
            retention.CommandText = "SELECT * FROM retention_state WHERE id=1";
            using var reader = retention.ExecuteReader(cancellation);
            if (reader.Read(cancellation))
            {
                var blocked = Convert.ToInt64(reader["blocked"]) != 0;
                var days = Convert.ToInt64(reader["days"]);
                var bytes = Convert.ToInt64(reader["max_bytes"]);
                diagnostics += $"\nRetention Age: {(days == 0 ? "Disabled" : $"{days:N0} Days")}" +
                    $"\nRetention Size Target: {(bytes == 0 ? "Disabled" :
                        $"{bytes / DatabaseSource.BytesPerMebibyte:N0} MiB")}" +
                    $"\nLive Journal Pages: {Convert.ToInt64(reader["live_bytes"]) /
                        DatabaseSource.BytesPerMebibyte:N1} MiB" +
                    $"\nPruned Connections: {Convert.ToInt64(reader["deleted_connections"]):N0}" +
                    $"\nPruned Endpoint Events: {Convert.ToInt64(reader["deleted_events"]):N0}" +
                    "\nRetention: " + (blocked ? "Size target exceeded; active data or pending uploads protected" :
                        "Protects active data and pending uploads");
                if (blocked)
                    health += "  •  Retention Blocked";
            }
            reader.Close();

            // A quiet destination with no backlog is healthy regardless of its last acknowledgement time.
            using var delivery = connection.ReadCommand(DatabaseSource.SqliteTimeoutSeconds);
            delivery.CommandText = """
                SELECT r.display_name,r.acknowledged_revision,m.revision,r.updated_us
                FROM replication_consumers r CROSS JOIN metadata m
                WHERE m.id=1 ORDER BY r.acknowledged_revision,r.target_id LIMIT 129
                """;
            using var destinations = delivery.ExecuteReader(cancellation);
            var count = 0;
            var stalled = false;
            while (destinations.Read(cancellation))
            {
                if (++count > 128)
                {
                    diagnostics += "\nMore destinations registered. Showing the 128 furthest behind.";
                    break;
                }
                var acknowledged = destinations.GetInt64(1);
                var latest = destinations.GetInt64(2);
                var updated = destinations.GetInt64(3);
                var backlog = Math.Max(0, latest - acknowledged);
                var late = backlog > 0 && updated < DatabaseSource.UtcNowUs - 300L * DatabaseSource.MicrosecondsPerSecond;
                stalled |= late;
                var name = destinations.GetString(0);
                name = name[..Math.Min(name.Length, 256)].Replace('\n', ' ').Replace('\r', ' ');
                diagnostics += $"\n\n{name}  •  {(late ? "No Progress for 5+ Minutes" :
                    backlog == 0 ? "Caught Up" : "Pending")}\nAcknowledged Revision {acknowledged:N0} of {latest:N0}" +
                    $"  •  {backlog:N0} Pending Revisions\nLast Progress: {CertificateInventory.At(updated)}";
            }
            if (stalled)
                health += "  •  Delivery Stalled";
        }
        return new(health, diagnostics);
    }

    private static string Display(string value) => value.Length == 0 ? EvidenceLabels.NotObserved : value;
}
