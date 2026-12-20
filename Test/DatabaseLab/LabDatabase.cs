using System.Data.Common;
using Cipherazzi.Data;
using Microsoft.Data.Sqlite;

// Shared fixtures for checks that need a private journal copy or a disposable server database.
internal static class LabDatabase
{
    public static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    // Compare the replicated values independently of server row IDs, revisions, and local query indexes.
    public static int[] ReplicatedFields(DbDataReader reader, string table) => Enumerable.Range(0, reader.FieldCount)
        .Where(index => reader.GetName(index) != "change_revision" && (table != "connections" ||
            reader.GetName(index) is not ("id" or "protocol_key" or "policy_fields" or "crypto_profile" or
                "transport" or "group_class" or "handshake_confirmation" or "http_host" or "http_hosts" or
                "ownership_until_us" or "loopback")))
        .OrderBy(reader.GetName, StringComparer.Ordinal).ToArray();

    private static (DbConnectionStringBuilder Builder, string Key) Catalog(DatabaseSource target) =>
        target.Provider == DatabaseProvider.SqlServer ?
            (new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(target.ConnectionString), "Initial Catalog") :
            (new Npgsql.NpgsqlConnectionStringBuilder(target.ConnectionString), "Database");

    private static void Administer(DatabaseSource target, DbConnectionStringBuilder builder, string key, string sql)
    {
        builder[key] = target.Provider == DatabaseProvider.SqlServer ? "master" : "postgres";
        using var connection = new DatabaseSource(target.Provider, builder.ConnectionString).CreateConnection();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    // Creates an empty database on the target's server and returns a source that connects to it.
    public static DatabaseSource CreateServerDatabase(DatabaseSource target, string name)
    {
        var (builder, key) = Catalog(target);
        Administer(target, builder, key, target.Provider == DatabaseProvider.SqlServer ?
            $"CREATE DATABASE [{name}]" : $"CREATE DATABASE \"{name}\"");
        builder[key] = name;
        return new(target.Provider, builder.ConnectionString);
    }

    // Drops a database created for a lab run after closing its other sessions.
    public static void DropServerDatabase(DatabaseSource database)
    {
        var (builder, key) = Catalog(database);
        var name = builder[key].ToString()!;
        if (!name.StartsWith("Cipherazzi", StringComparison.Ordinal))
            throw new InvalidOperationException("Unexpected test database name.");

        // A later database with the same name needs fresh physical connections.
        using var pool = database.CreateConnection();
        if (pool is Microsoft.Data.SqlClient.SqlConnection sql)
            Microsoft.Data.SqlClient.SqlConnection.ClearPool(sql);
        else if (pool is Npgsql.NpgsqlConnection postgres)
            Npgsql.NpgsqlConnection.ClearPool(postgres);
        Administer(database, builder, key, database.Provider == DatabaseProvider.SqlServer ?
            $"ALTER DATABASE [{name}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{name}]" :
            $"DROP DATABASE \"{name}\" WITH (FORCE)");
    }

    // Returns the open copy; pooling stays off so the file can be replaced or removed after disposal.
    public static SqliteConnection CopySqlite(string source, string destination)
    {
        using var original = (SqliteConnection)DatabaseSource.Sqlite(source).CreateConnection();
        var copy = new SqliteConnection($"Data Source={destination};Pooling=False");
        try
        {
            original.Open();
            copy.Open();
            original.BackupDatabase(copy);
            return copy;
        }
        catch
        {
            copy.Dispose();
            throw;
        }
    }
}
