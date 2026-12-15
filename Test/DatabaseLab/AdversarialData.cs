using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using Cipherazzi.Data;
using Microsoft.Data.Sqlite;

internal static class AdversarialData
{
    public static async Task RunAsync(string[] args)
    {
        var directory = Path.GetFullPath(args[1]);
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "timestamps.db");
        using (var copy = LabDatabase.CopySqlite(args[0], path))
        {
            using var command = copy.CreateCommand();
            command.CommandText = """
                DELETE FROM connection_certificates;
                DELETE FROM connections WHERE id NOT IN (SELECT id FROM connections ORDER BY id LIMIT 2);
                """;
            command.ExecuteNonQuery();
        }
        var results = new List<object>();
        var source = DatabaseSource.Sqlite(path);
        foreach (var (first, last) in new[] { (long.MinValue, long.MaxValue),
            (long.MinValue, long.MinValue + 1000000), (long.MaxValue - 1000000, long.MaxValue),
            (0L, 600000000L) })
        {
            using (var writer = new SqliteConnection($"Data Source={path};Pooling=False"))
            {
                writer.Open();
                using var command = writer.CreateCommand();
                command.CommandText = "UPDATE connections SET first_us=" +
                    "CASE WHEN id=(SELECT MIN(id) FROM connections) " +
                    "THEN @first ELSE @last END";
                command.Parameters.AddWithValue("@first", first);
                command.Parameters.AddWithValue("@last", last);
                command.ExecuteNonQuery();
            }
            // Measure timeline construction after opening and validating the journal on the test volume.
            var connection = source.OpenValidated(CancellationToken.None);
            var watch = Stopwatch.StartNew();
            using var cancellation = new CancellationTokenSource();
            var rejected = false;
            string? failure = null;
            try
            {
                // Corrupted timestamp ranges must not expand into an unbounded in-memory timeline.
                var snapshot = await Task.Run(() =>
                {
                    using var journal = connection;
                    cancellation.CancelAfter(TimeSpan.FromMilliseconds(200));
                    return Insights.ReadAnalytics(source, new Query("", "", false, PageCursor.Newest),
                        0, "Protocol", 20, cancellation.Token, journal);
                }).WaitAsync(TimeSpan.FromMilliseconds(750));
                if (first != 0 || snapshot.Total != 2 || snapshot.Timeline.Count > 62 ||
                    snapshot.Timeline.Sum(point => point.Count) != 2)
                    throw new InvalidOperationException(
                        "Invalid timestamps were accepted or a valid timeline lost observations.");
            }
            catch (Exception error) when (error is ArgumentOutOfRangeException or InvalidDataException)
            { rejected = true; }
            catch (Exception error) { failure = error.ToString(); }
            var passed = failure is null && (first == 0 ? !rejected : rejected);
            results.Add(new
            {
                first,
                last,
                result = passed ? "passed" : "failed",
                rejected,
                elapsed_ms = watch.Elapsed.TotalMilliseconds,
                failure
            });
            File.WriteAllText(Path.Combine(directory, "results.json"), JsonSerializer.Serialize(new
            {
                result = passed ? "passed" : "failed",
                scenarios = results
            }, new JsonSerializerOptions { WriteIndented = true }));
            if (!passed)
                throw new InvalidOperationException("Analytics failed its corrupt-timestamp deadline. " + failure);
        }
        using (var borrowed = source.OpenValidated(CancellationToken.None))
        {
            var query = new Query("", "", false, PageCursor.Newest);
            foreach (var dimension in new[] { "Protocol", "Group classification" })
                if (Insights.ReadAnalytics(source, query, 0, dimension, 20, default, borrowed).Total != 2)
                    throw new InvalidOperationException("Analytics changed data on a reused connection.");
        }
        // Damaged metadata retains its observation count without supplying inferred cryptographic evidence.
        using (var writer = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            writer.Open();
            using var command = writer.CreateCommand();
            command.CommandText = """
                UPDATE connections SET sni='',crypto_json=CASE WHEN id=(SELECT min(id) FROM connections)
                    THEN '{broken' ELSE '{"group_class":"Classical","transport":"UDP",
                        "handshake_confirmation":"Not confirmed by endpoint","http_host":"valid.test"}' END;
                """ + DatabaseSource.RebuildEvidenceColumns +
                // A damaged document can retain the host index flag from its last successful write.
                "UPDATE connections SET http_hosts=1 WHERE id=(SELECT min(id) FROM connections)";
            command.ExecuteNonQuery();
        }
        foreach (var (dimension, observed) in new[] { ("Group classification", "Classical"),
            ("Transport", "UDP"), ("Endpoint confirmation", "Not confirmed by endpoint"),
            ("Server name", "valid.test") })
        {
            var snapshot = Insights.ReadAnalytics(source, new Query("", "", false, PageCursor.Newest),
                0, dimension, 20, CancellationToken.None);
            if (snapshot.Total != 2 || snapshot.Breakdown.Count != 2 ||
                !snapshot.Breakdown.Any(row => row.Name == observed && row.Count == 1) ||
                !snapshot.Breakdown.Any(row => row.Name == "Not observed" && row.Count == 1))
                throw new InvalidOperationException("Damaged metadata changed the analytics denominator or evidence.");
        }
        var page = Database.Read(source, new Query("", "", false, PageCursor.Newest), default);
        var damaged = page.Rows.MinBy(row => row.Id)!;
        if (page.Rows.Count != 2 || !damaged.Value("Findings").Contains("could not be read") ||
            damaged.Properties.All(property => property.Name != "Read Status") ||
            page.Rows.MaxBy(row => row.Id)!.Value("GroupClass") != "Classical")
            throw new InvalidOperationException("A damaged row hid its neighbor or lost the evidence warning.");

        var matches = Database.Read(source, new Query("valid.test", "", false, PageCursor.Newest), default);
        if (matches.Rows.Count != 1 || matches.Rows[0].Id == damaged.Id)
            throw new InvalidOperationException("A damaged host list hid a matching observation.");
        results.Add(new { damaged_metadata = "passed", observations = 2, dimensions = 4 });
        VerifyHttpSpy(source);
        results.Add(new { http_store_identity = "passed", decoded_body_reuse = "passed" });
        File.WriteAllText(Path.Combine(directory, "results.json"), JsonSerializer.Serialize(new
        { result = "passed", scenarios = results }, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine("Timestamp, damaged metadata, and HTTP Spy recovery checks passed.");
    }

    private static void VerifyHttpSpy(DatabaseSource source)
    {
        using var journal = source.OpenValidated(default);
        using var run = journal.CreateCommand();
        run.CommandText = "SELECT id FROM capture_sessions LIMIT 1";
        var path = HttpSpyStore.StorePath(source);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var store = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = path, Pooling = false }.ToString());
        store.Open();
        using var command = store.CreateCommand();
        command.Parameters.AddWithValue("@run", (string)run.ExecuteScalar()!);
        command.Parameters.AddWithValue("@identity", Database.ReadStamp(source, default).Identity);
        void Execute(string sql)
        {
            command.CommandText = sql;
            command.ExecuteNonQuery();
        }
        void RequireMatch()
        {
            if (HttpSpyStore.ReadStamp(source, default) != ("store", 7L))
                throw new InvalidOperationException("Could not read a matching HTTP Spy store.");
        }
        void RequireMismatch()
        {
            using var output = new MemoryStream();
            try { HttpSpyStore.WriteHar(source, "", output, default); }
            catch (HttpSpyUnavailableException) when (output.Length == 0) { return; }
            throw new InvalidOperationException("Exported data from an unrelated HTTP Spy store.");
        }
        Execute($"""
            PRAGMA application_id={HttpSpyStore.ApplicationId};
            PRAGMA user_version=1;
            CREATE TABLE store(id INTEGER, database_id TEXT, revision INTEGER);
            INSERT INTO store VALUES(1,'store',7);
            CREATE TABLE sessions(run_id TEXT);
            INSERT INTO sessions VALUES(@run);
            CREATE TABLE exchanges(run_id TEXT);
            INSERT INTO exchanges VALUES(@run);
            """);
        RequireMatch();
        Execute("PRAGMA user_version=2; INSERT INTO exchanges VALUES('foreign-run')");
        RequireMismatch();
        Execute("DELETE FROM exchanges WHERE run_id='foreign-run'");
        RequireMatch();
        Execute("ALTER TABLE store ADD COLUMN journal_id TEXT; UPDATE store SET journal_id=@identity; " +
            "PRAGMA user_version=3");
        RequireMatch();
        Execute("UPDATE store SET journal_id='different-journal'");
        RequireMismatch();

        const string headers = "Content-Type: application/octet-stream\r\nContent-Encoding: gzip\r\n";
        byte[] binary = new byte[1024];
        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionMode.Compress, leaveOpen: true))
            gzip.Write(binary);
        var body = HttpMessageText.Prepare(headers, compressed.ToArray());
        var total = compressed.Length + 5;
        var file = HttpMessageText.BodyFile(headers, body, total, "/payload");
        var rendered = HttpMessageText.Render("HTTP/1.1 200 OK", headers, body, total, HttpPayloadView.Hex);
        if (file is not { Partial: true } || !ReferenceEquals(file.Bytes, body.Bytes) ||
            !body.Bytes.SequenceEqual(binary) || !rendered.Contains("5 more body bytes"))
            throw new InvalidOperationException("Decoded HTTP body or captured length changed between views.");
    }
}
