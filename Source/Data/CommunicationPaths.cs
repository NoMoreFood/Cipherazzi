using System.Data.Common;

namespace Cipherazzi.Data;

public enum PathOrder { Observations, Source, Destination, LastSeen }

public sealed record PathKey(bool Reports, string Computer, string SourceAddress, string SourceProcess,
    string DestinationAddress, string Peer, string ServerProcess, long Port, string Transport, string Protocol,
    string LocalRole)
{
    // Use the same expressions for grouping and drilldown, including missing names and unselected protocols.
    internal static string[] Fields(DatabaseSource source, bool reports)
    {
        if (!reports)
            return
            [
                "s.computer_name", "c.source_address", ObservationSql.SourceProcess, "c.destination_address",
                "COALESCE(NULLIF(c.sni,''),c.http_host,'')", ObservationSql.DestinationProcess,
                "c.destination_port", "COALESCE(c.transport,'TCP')", "COALESCE(c.tls_name,'')", "'client'"
            ];

        // A provider identifies the local computer and the remote peer, sometimes without reporting either role.
        var document = source.SafeJson("e.detail_json");
        string Field(string key) => source.JsonValue(document, key);
        return
        [
            "s.computer_name", $"COALESCE({Field(EndpointSocketFields.LocalAddress)},'')",
            $"COALESCE({Field("assessment.process")},'')", $"COALESCE({Field(EndpointSocketFields.RemoteAddress)},'')",
            "e.peer", "''", "e.port", $"COALESCE({Field("transport")},{Field("assessment.crypto.transport")},'')",
            "e.protocol", $"LOWER(COALESCE({Field("assessment.local_role")},{Field("role")},''))"
        ];
    }

    internal string Match(DatabaseSource source, DbCommand command, bool reports)
    {
        if (Reports != reports)
            throw new InvalidDataException("The selected path belongs to a different evidence source.");
        var fields = Fields(source, reports);
        object[] values = [Computer, SourceAddress, SourceProcess, DestinationAddress, Peer, ServerProcess,
            Port, Transport, Protocol, LocalRole];
        for (var index = 0; index < fields.Length; ++index)
        {
            var parameter = "@path" + index;
            DatabaseSource.AddParameter(command, parameter, values[index]);
            fields[index] += "=" + parameter;
        }
        return string.Join(" AND ", fields);
    }
}

public sealed record CommunicationPath(PathKey Key, long Count, long FirstUs, long LastUs, string? Cipher,
    string? KeyExchange, string? Confirmation, long Alerts, long Partial, long Unencrypted)
{
    public LinkProtection Protection { get; } = new();
}

public sealed record PathPage(List<CommunicationPath> Rows, long Paths, long Observations, long Largest)
{
    public static PathPage Read(DatabaseSource source, Query query, bool reports, string address, PathOrder order,
        int page, CancellationToken cancellation, DbConnection? connection = null) =>
        ReadGroups(source, query, reports, address, order, page, cancellation, connection);

    internal static PathPage ReadGroups(DatabaseSource source, Query query, bool reports, string address,
        PathOrder order, int? page, CancellationToken cancellation, DbConnection? connection,
        DbTransaction? transaction = null, FindingPolicy? policy = null)
    {
        using var owned = source.OpenIfNeeded(ref connection, cancellation);
        using var command = connection.ReadCommand(source.Provider == DatabaseProvider.Sqlite ?
            DatabaseSource.SqliteTimeoutSeconds : DatabaseSource.RemoteLongTimeoutSeconds, transaction);
        var where = reports ? InvestigationSql.EndpointWhere(source, query, command) :
            ObservationSql.Where(source, query, command);
        var table = reports ? "endpoint_events e" : "connections c";
        var alias = reports ? "e" : "c";
        var fields = PathKey.Fields(source, reports);

        // Local-only events such as certificate validation do not identify a communication path.
        if (reports)
            where += $" AND (e.peer<>'' OR {fields[3]}<>'')";
        if (address.Length > 0)
        {
            where += $" AND ({fields[1]}=@address OR {fields[3]}=@address)";
            DatabaseSource.AddParameter(command, "@address", address);
        }

        // Keep reports separate from captured flows so correlated events never add to the connection count.
        var document = source.SafeJson("e.detail_json");
        string Field(string key) => source.JsonValue(document, key);
        var evidence = reports ? $"""
            e.timestamp_us,e.timestamp_us,e.cipher,
            COALESCE(NULLIF({Field("assessment.group_name")},''),{Field("assessment.key_exchange")},''),e.result,
            CASE WHEN CAST({Field("success")} AS VARCHAR(5)) IN ('0','false') THEN 1 END,
            CAST(NULL AS INT),CAST(NULL AS INT)
            """ : $"""
            c.first_us,c.last_us,COALESCE(NULLIF(c.cipher_name,''),c.encryption),
            COALESCE(NULLIF(c.group_name,''),c.key_exchange),COALESCE(c.handshake_confirmation,''),
            CASE WHEN c.alert<>'' THEN 1 END,CASE WHEN {ObservationSql.Partial} THEN 1 END,
            CASE WHEN c.encryption IN ('Unencrypted','NULL') THEN 1 END
            """;
        const string keys = "computer,src,src_process,dst,peer,dst_process,port,transport,protocol,local_role";
        var count = source.Provider == DatabaseProvider.SqlServer ? "COUNT_BIG" : "COUNT";
        var extra = "";
        var group = keys;
        var result = $"{count}(*) OVER(),SUM({count}(*)) OVER(),MAX({count}(*)) OVER()";
        var paging = "";
        Dictionary<PathKey, int>? services = null;
        if (page is int number)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(number);
            var priority = order switch
            {
                PathOrder.Source => "src,src_process",
                PathOrder.Destination => "dst,peer,port",
                PathOrder.LastSeen => "MAX(last_seen) DESC",
                _ => $"{count}(*) DESC"
            };
            var sort = string.Join(',', priority.Split(',').Concat(keys.Split(',')).Distinct());
            var range = source.Provider == DatabaseProvider.SqlServer ?
                "OFFSET @skip ROWS FETCH NEXT @take ROWS ONLY" : "LIMIT @take OFFSET @skip";
            paging = $"ORDER BY {sort} {range}";
            DatabaseSource.AddParameter(command, "@skip", (long)number * query.PageSize);
            DatabaseSource.AddParameter(command, "@take", query.PageSize);
        }
        else
        {
            // Rate distinct selections before merging a service. Only the graph needs cryptographic evidence.
            services = [];
            policy ??= new();
            result = "facts";
            if (reports)
                evidence += ",e.detail_json";
            else
            {
                // Ordinary TLS 1.3 flows share compact readiness profiles. Earlier handshakes and application
                // exchanges also need the detailed DH, EMS, compression and authentication fields.
                var profile = source.Provider switch
                {
                    DatabaseProvider.Sqlite => $"CASE WHEN json_valid(c.crypto_profile) THEN " +
                        $"json({PqcInsights.SqliteCryptoProfile()}) END",
                    DatabaseProvider.SqlServer => "c.crypto_profile COLLATE Latin1_General_100_BIN2",
                    _ => "c.crypto_profile"
                };
                var detailed = PqcInsights.PolicyDetails(connection, application: true, identity: false);
                evidence += $",COALESCE(CASE WHEN c.tls_version={CryptoPolicy.Tls13Version} AND NOT ({detailed}) " +
                    $"THEN {profile} END,c.crypto_json),c.tls_version,c.key_exchange,c.authentication,c.encryption";
                result += ",tls,exchange,auth,encryption";
            }
            extra = "," + result;
            group += extra + ",partial,alert";
        }

        // Group before paging. A mixed field has no representative value, even if only some rows lack evidence.
        command.CommandText = $"""
            WITH samples({keys},first_seen,last_seen,cipher,exchange_name,confirmation,
                alert,partial,unencrypted{extra}) AS (
                SELECT {string.Join(',', fields)},{evidence}
                FROM {source.Prefix}{table} JOIN {source.Prefix}capture_sessions s ON s.id={alias}.run_id
                WHERE {where})
            SELECT {keys},{count}(*),MIN(first_seen),MAX(last_seen),
                CASE WHEN MIN(cipher)=MAX(cipher) THEN MIN(cipher) END,
                CASE WHEN MIN(exchange_name)=MAX(exchange_name) THEN MIN(exchange_name) END,
                CASE WHEN MIN(confirmation)=MAX(confirmation) THEN MIN(confirmation) END,
                {count}(alert),{count}(partial),{count}(unencrypted),{result}
            FROM samples GROUP BY {group}
            {paging}
            """;
        using var registration = cancellation.Register(command.Cancel);
        using var reader = command.ExecuteReader(cancellation);
        var rows = new List<CommunicationPath>();
        long paths = 0, observations = 0, largest = 0;
        while (reader.Read(cancellation))
        {
            cancellation.ThrowIfCancellationRequested();
            string Text(int index) => reader[index].ToString()!;
            string? Common(int index) => reader.IsDBNull(index) ? null : Text(index);
            long Number(int index) => Convert.ToInt64(reader[index]);
            var key = new PathKey(reports, Text(0), Text(1), Text(2), Text(3), Text(4), Text(5),
                Number(6), Text(7), Text(8), Text(9));
            var row = new CommunicationPath(key, Number(10), Number(11), Number(12), Common(13), Common(14),
                Common(15), Number(16), Number(17), Number(18));
            if (services is null)
            {
                rows.Add(row);
                if (rows.Count == 1)
                    (paths, observations, largest) = (Number(19), Number(20), Number(21));
                continue;
            }

            // Retain one drilldown key for mixed evidence without keeping individual profiles in memory.
            if (reports)
                row.Protection.Observe(row, policy!, Text(19));
            else
                row.Protection.Observe(row, policy!, Text(19), reader.IsDBNull(20) ? 0 : Convert.ToInt32(reader[20]),
                    Text(21), Text(22), Text(23));
            observations += row.Count;
            if (services.TryGetValue(key, out var index))
            {
                var prior = rows[index];
                prior.Protection.Add(row.Protection);
                rows[index] = prior with
                {
                    Count = prior.Count + row.Count, FirstUs = Math.Min(prior.FirstUs, row.FirstUs),
                    LastUs = Math.Max(prior.LastUs, row.LastUs), Alerts = prior.Alerts + row.Alerts,
                    Partial = prior.Partial + row.Partial, Unencrypted = prior.Unencrypted + row.Unencrypted,
                    Cipher = prior.Cipher == row.Cipher ? row.Cipher : null,
                    KeyExchange = prior.KeyExchange == row.KeyExchange ? row.KeyExchange : null,
                    Confirmation = prior.Confirmation == row.Confirmation ? row.Confirmation : null
                };
            }
            else
            {
                services.Add(key, index = rows.Count);
                rows.Add(row);
                ++paths;
            }
            largest = Math.Max(largest, rows[index].Count);
        }
        return new(rows, paths, observations, largest);
    }
}
