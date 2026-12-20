using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json.Serialization;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Npgsql;

namespace Cipherazzi.Data;

public enum DatabaseProvider { Sqlite, SqlServer, PostgreSql }

public sealed record DatabaseSource
{
    public const long CollectorApplicationId = 0x435A5A49;
    public const long CollectorSchemaVersion = 5;
    public const int SqliteProgressStep = 1000;
    public const int SqliteTimeoutSeconds = 2;
    public const int RemoteShortTimeoutSeconds = 5;
    public const int RemoteMediumTimeoutSeconds = 10;
    public const int RemoteQueryTimeoutSeconds = 30;
    public const int RemoteLongTimeoutSeconds = 60;
    public const int MaximumConfigBytes = 256 * 1024;
    public const int MaximumJsonEvidenceBytes = 2 * 1024 * 1024;
    public const int MaximumJsonDepth = 32;
    public const double BytesPerMebibyte = 1024.0 * 1024.0;
    public const long MaximumTimeSeconds = 253402300799L;
    internal const long MinimumTimeUs = -62135596800000000L;
    public const long MaximumTimeUs = (MaximumTimeSeconds + 1) * MicrosecondsPerSecond - 1;
    public const long MicrosecondsPerMillisecond = 1000L;
    public const long MicrosecondsPerSecond = 1000000L;

    // Journal timestamps use microseconds. Display and refresh boundaries use whole milliseconds.
    public static DateTimeOffset FromUnixMicroseconds(long timestampUs) =>
        DateTimeOffset.FromUnixTimeMilliseconds(timestampUs / MicrosecondsPerMillisecond);

    public static long UtcNowUs => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * MicrosecondsPerMillisecond;

    internal static double DurationMilliseconds(double microseconds) => microseconds / MicrosecondsPerMillisecond;

    private readonly string? localConnection;
    private static readonly Lazy<Dictionary<Rune, string>> caseVariants = new(() =>
    {
        // Derive literal case alternatives from the same invariant rules as local journal searches.
        var groups = new Dictionary<Rune, StringBuilder>();
        for (var scalar = 0; scalar <= 0x10ffff; scalar++)
        {
            if (!Rune.IsValid(scalar))
                continue;
            var value = new Rune(scalar);
            var lower = Rune.ToLowerInvariant(value);
            if (value == lower)
                continue;
            if (!groups.TryGetValue(lower, out var group))
                groups[lower] = group = new StringBuilder();
            group.Append(value.ToString());
        }
        return groups.ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
    });
    internal byte[] ProtectedConnection { get; } = [];
    public DatabaseProvider Provider { get; }
    public string CacheKey { get; } = Guid.NewGuid().ToString("N");
    [JsonIgnore]
    public string ConnectionString
    {
        get
        {
            if (Provider == DatabaseProvider.Sqlite)
                return localConnection!;
            if (!OperatingSystem.IsWindows())
                throw new PlatformNotSupportedException("Protected server connections require Windows.");
            return ConnectionCredentials.Unprotect(Provider, ProtectedConnection);
        }
    }

    public DatabaseSource(DatabaseProvider provider, string connectionString)
    {
        Provider = provider;
        if (provider == DatabaseProvider.Sqlite)
        {
            localConnection = connectionString;
            FilePath = new SqliteConnectionStringBuilder(connectionString).DataSource;
            DisplayName = FilePath;
            return;
        }
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Protected server connections require Windows.");
        if (provider is not (DatabaseProvider.SqlServer or DatabaseProvider.PostgreSql))
            throw new ArgumentException("Choose SQL Server or PostgreSQL.");

        // Retain only the protected connection and public display details between database operations.
        if (provider == DatabaseProvider.SqlServer)
        {
            var sql = new SqlConnectionStringBuilder(connectionString);
            DisplayName = $"SQL Server · {sql.DataSource} / {sql.InitialCatalog}";
        }
        else
        {
            var pg = new NpgsqlConnectionStringBuilder(connectionString);
            DisplayName = $"PostgreSQL · {pg.Host} / {pg.Database}";
        }
        ProtectedConnection = ConnectionCredentials.Protect(provider, connectionString);
    }

    public override string ToString() => DisplayName;

    public static DatabaseSource Sqlite(string path, bool write = false) =>
        new(DatabaseProvider.Sqlite, SqliteConnectionString(Path.GetFullPath(path), write));

    internal static string SqliteConnectionString(string path, bool write = false) =>
        new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = write ? SqliteOpenMode.ReadWrite : SqliteOpenMode.ReadOnly,
            Cache = SqliteCacheMode.Private,
            Pooling = false,
            DefaultTimeout = SqliteTimeoutSeconds
        }.ToString();

    public int QuickTimeoutSeconds => Provider == DatabaseProvider.Sqlite ?
        SqliteTimeoutSeconds : RemoteShortTimeoutSeconds;
    public string Prefix => Provider == DatabaseProvider.Sqlite ? "" : "cipherazzi.";

    // A read-only capture can lack optional service metadata until a collector writes to it.
    internal static bool HasServiceNames(DbConnection? connection) => connection is not SqliteConnection sqlite ||
        SQLitePCL.raw.sqlite3_table_column_metadata(sqlite.Handle, "main", "connections", "source_service_name",
            out _, out _, out _, out _, out _) == SQLitePCL.raw.SQLITE_OK;

    public string FilePath { get; } = "";
    public string DisplayName { get; }

    internal bool HasEvidenceColumns { get; private set; }

    internal string Evidence(string key)
    {
        var projected = key is "transport" or "group_class" or "handshake_confirmation" or "http_host";
        if (Provider == DatabaseProvider.Sqlite && (projected || key == "loopback"))
            return "c." + key;
        var value = JsonValue(key == "http_host" ? JsonWithProperty("c.crypto_json", key) :
            SafeJson("c.crypto_json"), key);
        if (!HasEvidenceColumns || !projected)
            return value;
        if (Provider == DatabaseProvider.SqlServer)
            value += " COLLATE DATABASE_DEFAULT";
        return $"CASE WHEN c.policy_fields IS NULL THEN {value} ELSE c.{key} END";
    }

    // Seek by a bounded key while preserving the exact comparison for long or padded protocol names.
    internal string ProtocolMatch(string predicate)
    {
        var key = Provider == DatabaseProvider.SqlServer ? "c.protocol_key" :
            $"left(c.tls_name,{Query.MaximumProtocolLength})";
        var match = "c.tls_name" + predicate;
        return HasEvidenceColumns ? $"({key}{predicate} AND {match})" : match;
    }

    // Rebuilds a local journal's evidence columns from crypto_json, as the collector writes them, for rows that
    // were edited outside the collector.
    public static readonly string RebuildEvidenceColumns = $"""
        UPDATE connections SET
            crypto_profile=CASE WHEN json_valid(crypto_json) THEN CASE WHEN json_type(crypto_json)='object' THEN
                json_extract(crypto_json,{string.Join(',', PqcInsights.ProfileFields.Select(field => $"'$.{field}'"))})
                END END,
            transport=CASE WHEN json_valid(crypto_json) THEN COALESCE(json_extract(crypto_json,'$.transport'),'TCP')
                END,
            group_class=CASE WHEN json_valid(crypto_json) THEN json_extract(crypto_json,'$.group_class') END,
            handshake_confirmation=CASE WHEN json_valid(crypto_json) THEN
                json_extract(crypto_json,'$.handshake_confirmation') END,
            http_host=CASE WHEN json_valid(crypto_json) THEN json_extract(crypto_json,'$.http_host') END,
            http_hosts=CASE WHEN json_valid(crypto_json) THEN json_type(crypto_json,'$.http_hosts') IS NOT NULL
                ELSE 0 END,
            ownership_until_us=CASE WHEN json_valid(crypto_json) THEN
                CASE WHEN json_type(crypto_json,'$.ownership_until_us')='integer' THEN
                    json_extract(crypto_json,'$.ownership_until_us') END END,
            loopback=CASE WHEN json_valid(crypto_json) THEN
                COALESCE(CAST(json_extract(crypto_json,'$.loopback') AS VARCHAR(5)),'') IN ('true','1') ELSE 0 END;
        """;

    internal string TextEquals(DbCommand command, string expression, string parameter, string literal) =>
        Provider == DatabaseProvider.Sqlite ? $"cipherazzi_lower({expression})=cipherazzi_lower({parameter})" :
            ServerMatch(command, [expression], parameter, literal, prefix: false, exact: true);

    internal string TextMatch(DbCommand command, string expression, string parameter, string literal,
        bool prefix = false) => TextMatch(command, [expression], parameter, literal, prefix);

    internal string TextMatch(DbCommand command, IReadOnlyList<string> expressions, string parameter, string literal,
        bool prefix = false)
    {
        if (Provider != DatabaseProvider.Sqlite)
            return ServerMatch(command, expressions, parameter, literal, prefix, exact: false);

        // SQLite text patterns stop at NUL. A literal containing it cannot match a searchable field.
        if (literal.Contains('\0'))
            return "0";
        var text = literal.ToLowerInvariant();
        if (literal.Length > Query.MaximumSearchLength)
        {
            // Free-form certificate searches can exceed SQLite's pattern limit.
            var needle = parameter + "_needle";
            if (!command.Parameters.Contains(needle))
                AddParameter(command, needle, text);
            var test = prefix ? "=1" : ">0";
            return "(" + string.Join(" OR ", expressions.Select(field =>
                $"instr(cipherazzi_lower(substr({field},1,length({field}))),{needle}){test}")) + ")";
        }
        if (Ascii.IsValid(text) && text.EnumerateRunes().All(value =>
            !caseVariants.Value.TryGetValue(value, out var alternatives) || Ascii.IsValid(alternatives)))
            return "(" + string.Join(" OR ", expressions.Select(field =>
                $"{field} LIKE {parameter} ESCAPE '\\'")) + ")";

        // Match invariant case alternatives inside SQLite so a journal scan stays in native code.
        var bound = parameter + "_glob";
        if (!command.Parameters.Contains(bound))
        {
            var pattern = new StringBuilder(prefix ? "" : "*");
            foreach (var value in text.EnumerateRunes())
            {
                if (caseVariants.Value.TryGetValue(value, out var alternatives))
                    pattern.Append('[').Append(value.ToString()).Append(alternatives).Append(']');
                else if (value.Value is '*' or '?' or '[')
                    pattern.Append('[').Append((char)value.Value).Append(']');
                else
                    pattern.Append(value.ToString());
            }
            AddParameter(command, bound, pattern.Append('*').ToString());
        }
        return "(" + string.Join(" OR ", expressions.Select(expression => $"{expression} GLOB {bound}")) + ")";
    }

    private string ServerMatch(DbCommand command, IReadOnlyList<string> expressions, string parameter,
        string literal, bool prefix, bool exact)
    {
        var bound = parameter + "_literal";
        var upper = parameter + "_upper";
        var lower = parameter + "_lower";
        var minimum = parameter + "_minimum";
        var text = Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(literal)).ToLowerInvariant();
        var binaryPattern = Provider == DatabaseProvider.SqlServer && text.EnumerateRunes().All(value =>
            !caseVariants.Value.TryGetValue(value, out var group) || value.Value <= char.MaxValue &&
                !group.Any(char.IsSurrogate));
        if (!command.Parameters.Contains(bound))
        {
            // Fold only characters that can match the literal; full Unicode maps are costly for every field.
            var variants = new StringBuilder();
            var replacements = new StringBuilder();
            foreach (var value in text.EnumerateRunes().Distinct())
            {
                if (!caseVariants.Value.TryGetValue(value, out var group))
                    continue;
                foreach (var alternative in group.EnumerateRunes())
                {
                    variants.Append(alternative.ToString());
                    replacements.Append(value.ToString());
                }
            }
            AddParameter(command, upper, variants.ToString());
            AddParameter(command, lower, replacements.ToString());
            AddParameter(command, minimum, text.EnumerateRunes().Count());
            if (binaryPattern)
            {
                // BMP alternatives occupy one UTF-16 code unit; supplementary case pairs use translation.
                var pattern = new StringBuilder(prefix || exact ? "" : "%");
                foreach (var value in text.EnumerateRunes())
                    if (caseVariants.Value.TryGetValue(value, out var group))
                        pattern.Append('[').Append(value.ToString()).Append(group).Append(']');
                    else
                        pattern.Append(InvestigationSql.Escape(value.ToString()));
                pattern.Append(exact ? '\u0001' : '%');
                AddParameter(command, bound, pattern.ToString());
            }
            else
                AddParameter(command, bound, exact ? text :
                    (prefix ? "" : "%") + InvestigationSql.Escape(text) + "%");
        }

        // UTF-8 binary translation preserves supplementary scalars and avoids linguistic normalization.
        static string Utf8(string value) =>
            $"CONVERT(varchar(max),({value}) COLLATE Latin1_General_100_BIN2_UTF8)";
        var translate = ((string)command.Parameters[upper].Value!).Length > 0;
        var utf8Server = command.Connection is NpgsqlConnection postgres &&
            postgres.PostgresParameters.TryGetValue("server_encoding", out var encoding) && encoding == "UTF8";
        return "(" + string.Join(" OR ", expressions.Select(expression =>
        {
            if (Provider == DatabaseProvider.PostgreSql)
            {
                var value = $"({expression}) COLLATE pg_catalog.\"C\"";
                if (translate)
                {
                    var translated = $"TRANSLATE({value},{upper},{lower})";
                    value = utf8Server ? $"CASE WHEN OCTET_LENGTH({expression})=CHAR_LENGTH({expression}) " +
                        $"THEN LOWER({value}) ELSE {translated} END" : translated;
                }
                var match = exact ? $"{value}={bound}" : $"{value} LIKE {bound} ESCAPE '\\'";
                return $"CASE WHEN CHAR_LENGTH({expression})>={minimum} THEN " +
                    $"CASE WHEN {match} THEN 1 ELSE 0 END ELSE 0 END=1";
            }
            string predicate;
            var unicode = $"CONVERT(nvarchar(max),({expression}))";
            if (binaryPattern)
                predicate = $"({unicode}{(exact ? "+NCHAR(1)" : "")}) COLLATE Latin1_General_100_BIN2 " +
                    $"LIKE {bound} COLLATE Latin1_General_100_BIN2 ESCAPE '\\'";
            else
            {
                var input = Utf8(expression);

                // ASCII text uses ordinary casing without building a translation table per row.
                var folded = translate ? $"CASE WHEN DATALENGTH({expression})=2*DATALENGTH({input}) " +
                    $"THEN LOWER({input}) ELSE TRANSLATE({input},{Utf8(upper)},{Utf8(lower)}) END" : input;
                predicate = exact ? $"CONVERT(varbinary(max),{folded})=CONVERT(varbinary(max),{Utf8(bound)})" :
                    $"{folded} LIKE {Utf8(bound)} ESCAPE '\\'";
            }
            return $"CASE WHEN DATALENGTH({unicode})>=2*{minimum} THEN " +
                $"CASE WHEN {predicate} THEN 1 ELSE 0 END ELSE 0 END=1";
        })) + ")";
    }

    internal string JsonHasEscapes(string expression) => Provider switch
    {
        DatabaseProvider.SqlServer => $"CHARINDEX('\\',({expression}) COLLATE Latin1_General_100_BIN2)>0",
        DatabaseProvider.PostgreSql => $"STRPOS({expression},'\\')>0",
        _ => $"INSTR({expression},'\\')>0"
    };

    internal string JsonWithProperty(string expression, string key) => Provider switch
    {
        DatabaseProvider.SqlServer => $"CASE WHEN {JsonHasEscapes(expression)} OR " +
            $"CHARINDEX('\"{key}\"',({expression}) COLLATE Latin1_General_100_BIN2)>0 " +
            $"THEN {SafeJson(expression)} ELSE '{{}}' END",
        DatabaseProvider.PostgreSql => $"CASE WHEN {JsonHasEscapes(expression)} OR " +
            $"STRPOS({expression},'\"{key}\"')>0 THEN {SafeJson(expression)} ELSE '{{}}' END",
        _ => SafeJson(expression)
    };

    internal string JsonValue(string column, string key) => Provider switch
    {
        DatabaseProvider.SqlServer => $"JSON_VALUE({column},'$.{key}')",
        DatabaseProvider.PostgreSql => key.Contains('.') ?
            $"({column}::jsonb#>>'{{{key.Replace('.', ',')}}}')" : $"({column}::jsonb->>'{key}')",
        _ => $"json_extract({column},'$.{key}')"
    };

    internal bool NeedsInputValidator { get; private set; }
    internal string PostgresInputValidator => NeedsInputValidator ?
        "cipherazzi.input_is_valid" : "pg_catalog.pg_input_is_valid";

    internal string SafeJson(string column) => Provider switch
    {
        DatabaseProvider.SqlServer => $"CASE WHEN ISJSON({column})=1 AND " +
            $"LEFT(TRIM(NCHAR(9)+NCHAR(10)+NCHAR(13)+N' ' FROM {column}),1)=N'{{' THEN {column} END",
        DatabaseProvider.PostgreSql => $"CASE WHEN {PostgresInputValidator}({column},'jsonb') " +
            $"THEN CASE WHEN jsonb_typeof(({column})::jsonb)='object' THEN {column} END END",
        _ => $"CASE WHEN json_valid({column}) THEN CASE WHEN json_type({column})='object' " +
            $"THEN {column} END END"
    };

    internal string JsonScalar(string column, string key, bool integer = false,
        long minimum = long.MinValue, long maximum = long.MaxValue)
    {
        // Only a single field of the expected JSON type can identify an association or operation timestamp.
        var split = key.LastIndexOf('.');
        var parent = split < 0 ? "" : key[..split];
        var field = split < 0 ? key : key[(split + 1)..];
        var document = SafeJson(column);
        var path = parent.Length == 0 ? "" : $",'$.{parent}'";
        var bounds = FormattableString.Invariant($"{minimum} AND {maximum}");
        string Scalar(string rows, string condition, string value, string name = "key") =>
            $"(SELECT CASE WHEN COUNT(*)=1 THEN MAX(CASE WHEN {condition} THEN {value} END) END " +
            $"FROM {rows} WHERE {JsonKeyEquals(name, field)})";

        if (Provider == DatabaseProvider.SqlServer)
        {
            var value = integer ? "TRY_CONVERT(bigint,[value])" : "[value]";
            var condition = integer ? $"[type]=2 AND {value} BETWEEN {bounds}" : "[type]=1";
            return Scalar($"OPENJSON({document}{path})", condition, value, "[key]");
        }
        if (Provider == DatabaseProvider.PostgreSql)
        {
            var container = parent.Length == 0 ? $"({document})::json" :
                $"(({document})::json#>'{{{parent.Replace('.', ',')}}}')";
            container = $"CASE WHEN json_typeof({container})='object' THEN {container} ELSE '{{}}'::json END";
            var number = "(value::text)::bigint";
            var value = integer ? $"CASE WHEN {PostgresInputValidator}(value::text,'bigint') " +
                $"THEN {number} END" : "(value#>>'{}')";
            var condition = integer ? $"json_typeof(value)='number' AND {value} BETWEEN {bounds}" :
                "json_typeof(value)='string'";
            return Scalar($"json_each({container})", condition, value);
        }
        var sqliteCondition = integer ? $"type='integer' AND typeof(atom)='integer' " +
            $"AND atom BETWEEN {bounds}" : "type='text'";
        return Scalar($"json_each({document}{path})", sqliteCondition, "atom");
    }

    // SQL string equality pads trailing spaces; JSON member names require an exact binary value and byte length.
    internal string JsonKeyEquals(string expression, string name) => Provider == DatabaseProvider.SqlServer ?
        $"({expression} COLLATE Latin1_General_100_BIN2=N'{name}' AND DATALENGTH({expression})={name.Length * 2})" :
        $"{expression}='{name}'";

    public DbConnection CreateConnection() => Provider switch
    {
        DatabaseProvider.Sqlite => new SqliteConnection(ConnectionString),
        DatabaseProvider.SqlServer => new SqlConnection(ConnectionString),
        _ => new NpgsqlConnection(ConnectionString)
    };

    // Interrupt native scans even when an aggregate has not returned its first managed row.
    internal static void RegisterCancellation(SqliteConnection connection, CancellationToken cancellation)
    {
        if (cancellation.CanBeCanceled)
            SQLitePCL.raw.sqlite3_progress_handler(connection.Handle, SqliteProgressStep,
                state => ((CancellationToken)state).IsCancellationRequested ? 1 : 0, cancellation);
    }

    public async Task<DbConnection> OpenConnectionAsync(CancellationToken cancellation = default)
    {
        cancellation.ThrowIfCancellationRequested();
        var connection = CreateConnection();
        Task? opening = null;
        try
        {
            opening = connection.OpenAsync(cancellation);
            await opening.WaitAsync(cancellation).ConfigureAwait(false);
            if (connection is NpgsqlConnection postgres)
                NeedsInputValidator = postgres.PostgreSqlVersion.Major < 16;
            else if (connection is SqliteConnection sqlite)
            {
                // Apply the same invariant text matching to Unicode process and provider names.
                sqlite.CreateFunction<string?, string?>("cipherazzi_lower", value => value?.ToLowerInvariant(),
                    isDeterministic: true);

                RegisterCancellation(sqlite, cancellation);
            }
            return connection;
        }
        catch
        {
            // Some provider negotiation stages ignore cancellation; release them when opening actually finishes.
            if (opening is { IsCompleted: false })
                _ = opening.ContinueWith(completed =>
                {
                    _ = completed.Exception;
                    connection.Dispose();
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            else
                connection.Dispose();
            throw;
        }
    }

    public static DatabaseSource FromEnvironment(string provider, string variable)
    {
        var kind = provider.ToLowerInvariant() switch
        {
            "sqlserver" or "mssql" => DatabaseProvider.SqlServer,
            "postgresql" or "postgres" => DatabaseProvider.PostgreSql,
            _ => throw new ArgumentException("Choose sqlserver or postgresql.")
        };
        var connection = Environment.GetEnvironmentVariable(variable);
        if (string.IsNullOrWhiteSpace(connection))
            throw new ArgumentException($"Set the {variable} environment variable to the connection string.");
        return new DatabaseSource(kind, connection);
    }

    internal DbTransaction BeginRead(DbConnection connection, CancellationToken cancellation) =>
        connection is SqliteConnection sqlite ? sqlite.BeginTransaction(deferred: true) :
        connection.BeginTransactionAsync(Provider == DatabaseProvider.SqlServer ?
            IsolationLevel.Snapshot : IsolationLevel.RepeatableRead, cancellation).AsTask().GetAwaiter().GetResult();

    public static void AddParameter(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }

    internal string SelectTop(int count) => Provider == DatabaseProvider.SqlServer ? $"TOP ({count}) " : "";
    internal string Limit(int count) => Provider == DatabaseProvider.SqlServer ? "" : $"LIMIT {count}";

    // Return a disposable owner only when the caller did not lend a validated connection.
    internal DbConnection? OpenIfNeeded([NotNull] ref DbConnection? connection, CancellationToken cancellation)
    {
        if (connection is not null)
            return null;
        return connection = OpenValidated(cancellation);
    }

    internal DbConnection OpenValidated(CancellationToken cancellation)
    {
        var connection = OpenConnectionAsync(cancellation).GetAwaiter().GetResult();
        try
        {
            Validate(connection, cancellation);
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    public void Validate(DbConnection connection, CancellationToken cancellation = default)
    {
        using var command = connection.ReadCommand(QuickTimeoutSeconds);
        cancellation.ThrowIfCancellationRequested();
        if (Provider == DatabaseProvider.Sqlite)
        {
            command.CommandText = "PRAGMA application_id";
            if (Convert.ToInt64(command.ExecuteScalar(cancellation)) != CollectorApplicationId)
                throw new InvalidDataException("Choose a database created by the Cipherazzi collector.");
            command.CommandText = "PRAGMA trusted_schema=OFF";
            cancellation.ThrowIfCancellationRequested();
            command.ExecuteNonQuery(cancellation);
        }
        cancellation.ThrowIfCancellationRequested();
        // Detect the optional relay projections in the existing validation round trip.
        var projected = Provider switch
        {
            DatabaseProvider.SqlServer => "COL_LENGTH('cipherazzi.connections','policy_fields')",
            DatabaseProvider.PostgreSql => "(SELECT attnum FROM pg_attribute WHERE " +
                "attrelid='cipherazzi.connections'::regclass AND attname='policy_fields' AND NOT attisdropped)",
            _ => "NULL"
        };
        command.CommandText = $"SELECT schema_version,{projected} FROM {Prefix}metadata WHERE id=1";
        using var reader = command.ExecuteReader(cancellation);
        if (!reader.Read(cancellation) || Convert.ToInt64(reader[0]) != CollectorSchemaVersion)
            throw new InvalidDataException("This database schema is not supported. Use a new collector database.");
        HasEvidenceColumns = !reader.IsDBNull(1);
    }
}
