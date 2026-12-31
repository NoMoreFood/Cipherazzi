using static Cipherazzi.UiTests.Program;
using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using Cipherazzi.Data;
using Cipherazzi.Viewer;
using Microsoft.Data.Sqlite;

namespace Cipherazzi.UiTests;

internal static class RefreshUi
{
    private static T Field<T>(object value, string name)
    {
        for (var type = value.GetType(); type is not null; type = type.BaseType)
            if (type.GetField(name, BindingFlags.Instance | BindingFlags.NonPublic) is { } field)
                return (T)field.GetValue(value)!;
        throw new MissingFieldException(name);
    }

    private static int Page(object view) => view is EndpointView ?
        Field<PageNavigator<(long, string)>>(view, "pages").Page : Field<PageNavigator<PageCursor>>(view, "pages").Page;

    public static int Run(string[] args)
    {
        var output = Path.GetFullPath(args[1]);
        Directory.CreateDirectory(output);
        var path = Path.Combine(output, "refresh.db");
        using var writer = new SqliteConnection($"Data Source={path};Pooling=False");
        writer.Open();
        using (var original = (SqliteConnection)DatabaseSource.Sqlite(args[0]).CreateConnection())
        {
            original.Open();
            original.BackupDatabase(writer);
        }
        using var command = writer.CreateCommand();
        var source = DatabaseSource.Sqlite(path);
        var settings = new ViewerSettings { Live = false, AnalyticsMinutes = 0, AnalyticsRefreshSeconds = 1 };
        using var window = new MainForm(source, settings)
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000)
        };
        var checks = new List<string>();
        var exit = 0;
        void Check(bool condition, string message)
        {
            if (!condition)
                throw new InvalidOperationException(message);
            checks.Add(message);
        }
        window.Shown += async (_, _) =>
        {
            try
            {
                var grid = Field<DataGridView>(window, "grid");
                var live = Field<CheckBox>(window, "live");
                var tabs = Field<TabControl>(window, "tabs");
                var query = new Query("", "", false, PageCursor.Newest);
                await Until(() => grid.RowCount == 250 && !Field<bool>(window, "loading"));

                // Live health checks must preserve the loaded page, including after a durable heartbeat update.
                live.Checked = true;
                await Until(() => !Field<bool>(window, "loading"));
                var rows = Field<List<ConnectionRow>>(window, "rows");
                var firstColumn = grid.Columns.GetFirstColumn(DataGridViewElementStates.Visible)!.Index;
                grid.CurrentCell = grid.Rows[1].Cells[firstColumn];
                var inspector = Field<PropertyInspector>(window, "details").Grid;
                await Until(() => inspector.SelectedObject is not null);
                var stamp = Database.ReadStamp(source, default);
                command.CommandText = "UPDATE metadata SET revision=revision+1;" +
                    "UPDATE capture_sessions SET packets=packets+1,updated_us=@now," +
                    "change_revision=(SELECT revision FROM metadata)";
                command.Parameters.AddWithValue("@now", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000);
                command.ExecuteNonQuery();
                command.Parameters.Clear();
                var refreshed = Field<DateTime>(window, "healthRefreshed");
                await Until(() => Field<DateTime>(window, "healthRefreshed") > refreshed);
                await Task.Delay(5500);
                Check(ReferenceEquals(rows, Field<List<ConnectionRow>>(window, "rows")) &&
                    Database.ReadStamp(source, default) == stamp,
                    "Repeated health checks and heartbeat-only revisions preserve the connection page");
                var inspected = inspector.SelectedObject;
                command.CommandText = """
                    BEGIN IMMEDIATE;
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    UPDATE connections SET detail='Updated live observation',
                        change_revision=(SELECT revision FROM metadata) WHERE id=@id;
                    COMMIT;
                    """;
                command.Parameters.AddWithValue("@id", rows[0].Id);
                command.ExecuteNonQuery();
                command.Parameters.Clear();
                await Until(() => Field<List<ConnectionRow>>(window, "rows")[0].Value("Note") ==
                    "Updated live observation");
                var updatedRows = Field<List<ConnectionRow>>(window, "rows");
                Check(!ReferenceEquals(rows[0], updatedRows[0]) && ReferenceEquals(rows[1], updatedRows[1]) &&
                    grid.CurrentRow?.Index == 1 && ReferenceEquals(inspector.SelectedObject, inspected),
                    "A live update replaces its decoded row and preserves the untouched inspector and selection");

                // Reuse a retired row number for a different flow at the same position in the live page.
                command.CommandText = """
                    BEGIN IMMEDIATE;
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    DELETE FROM connection_certificates WHERE (run_id,flow_id) IN
                        (SELECT run_id,flow_id FROM connections WHERE id=@id);
                    UPDATE connections SET flow_id=(SELECT max(flow_id)+1 FROM connections),
                        change_revision=(SELECT revision FROM metadata) WHERE id=@id;
                    COMMIT;
                    """;
                command.Parameters.AddWithValue("@id", rows[1].Id);
                command.ExecuteNonQuery();
                command.Parameters.Clear();
                await Until(() => Field<List<ConnectionRow>>(window, "rows")[1].Identity != rows[1].Identity);
                Check(grid.CurrentRow is null, "Retention clears selection when another flow reuses the row ID");

                // Keep the connection and readiness grids scrollable even at 100% scaling.
                window.ClientSize = new Size(1000, 650);
                grid.Columns["Findings"]!.Width = 480;
                grid.CurrentCell = grid.Rows[3].Cells["Peer"];
                grid.HorizontalScrollingOffset = 160;

                // Move a connection to the top while the reader scrolls away from the selection.
                command.CommandText = """
                    BEGIN IMMEDIATE;
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    UPDATE connections SET first_us=@time,last_us=@time,
                        change_revision=(SELECT revision FROM metadata) WHERE id=@id;
                    COMMIT;
                    """;
                command.Parameters.AddWithValue("@id", rows[120].Id);
                command.Parameters.AddWithValue("@time", rows[0].FirstUs + 1);
                command.ExecuteNonQuery();
                command.Parameters.Clear();
                for (var index = 30; index <= 45; ++index)
                {
                    grid.FirstDisplayedScrollingRowIndex = index;
                    await Task.Delay(25);
                }
                Check(grid.CurrentRow?.Index == 3 && grid.FirstDisplayedScrollingRowIndex == 45,
                    "Live reordering waits for scrolling to stop");
                var movements = new List<int>();
                void Moved(object? sender, ScrollEventArgs e) => movements.Add(grid.FirstDisplayedScrollingRowIndex);
                grid.Scroll += Moved;
                await Until(() => Field<List<ConnectionRow>>(window, "rows")[0].Identity == rows[120].Identity);
                grid.Scroll -= Moved;
                Check(movements is [46] && grid.HorizontalScrollingOffset == 160 &&
                    grid.CurrentCell == grid.Rows[4].Cells["Peer"] && grid.SelectedRows.Count == 1 &&
                    grid.CurrentRow!.Selected, "Live refresh preserves the viewport without visiting the selection");
                live.Checked = false;

                // Each inactive data set stays cached while readiness coverage can still change.
                tabs.SelectedIndex = 2;
                var analytics = tabs.SelectedTab!.Controls.OfType<AnalyticsView>().Single();
                await Until(() => Field<AnalyticsSnapshot?>(analytics, "snapshot") is not null &&
                    !Field<bool>(analytics, "loading"));
                var snapshot = Field<AnalyticsSnapshot>(analytics, "snapshot");

                // Export destinations must preserve a journal even when it has a misleading extension.
                var protectedPath = Path.Combine(output, "journal.csv");
                File.Copy(path, protectedPath);
                var originalBytes = File.ReadAllBytes(protectedPath);
                var rejected = false;
                try { await AnalyticsView.ExportAsync(snapshot, protectedPath); }
                catch (ArgumentException) { rejected = true; }
                Check(rejected && File.ReadAllBytes(protectedPath).SequenceEqual(originalBytes),
                    "Analytics export preserves an existing capture journal");
                var replacedJournal = Path.Combine(output, "replaced-journal.csv");
                var replacedSource = DatabaseSource.Sqlite(replacedJournal);
                rejected = false;
                try { await AnalyticsView.ExportAsync(snapshot, replacedJournal, replacedSource); }
                catch (ArgumentException) { rejected = true; }
                Check(rejected && !File.Exists(replacedJournal),
                    "Analytics export reserves the journal path while a replacement journal is absent");
                rejected = false;
                try { settings.Save(protectedPath); }
                catch (ArgumentException) { rejected = true; }
                Check(rejected && File.ReadAllBytes(protectedPath).SequenceEqual(originalBytes),
                    "Configuration export preserves an existing capture journal");
                foreach (var explicitOutput in new[] { false, true })
                {
                    var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "Cipherazzi.Viewer.exe"))
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        WindowStyle = ProcessWindowStyle.Hidden,
                        RedirectStandardError = true
                    };
                    start.ArgumentList.Add("--verify-ui");
                    start.ArgumentList.Add(protectedPath);
                    if (explicitOutput)
                        start.ArgumentList.Add(protectedPath);
                    using var process = Process.Start(start)!;
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                    var error = process.StandardError.ReadToEndAsync();
                    try { await process.WaitForExitAsync(timeout.Token); }
                    catch (OperationCanceledException)
                    {
                        process.Kill(entireProcessTree: true);
                        await process.WaitForExitAsync();
                        throw;
                    }
                    Check(process.ExitCode == 1 && (await error).Contains(explicitOutput ?
                        "separate from the capture journal" : "separate output image path", StringComparison.Ordinal) &&
                        File.ReadAllBytes(protectedPath).SequenceEqual(originalBytes),
                        explicitOutput ? "UI verification refuses to overwrite its journal with a screenshot" :
                            "UI verification requires a separate screenshot argument");
                }
                var exported = Path.Combine(output, "analytics.csv");
                await AnalyticsView.ExportAsync(snapshot with
                {
                    Breakdown = [new("=example,\"Δ\"", 1, 1.25, null)]
                }, exported);
                Check(File.ReadAllBytes(exported).Take(3).SequenceEqual(new byte[] { 0xef, 0xbb, 0xbf }) &&
                    File.ReadAllText(exported).Contains("\"'=example,\"\"Δ\"\"\"", StringComparison.Ordinal),
                    "Analytics export retains Unicode and spreadsheet-safe CSV escaping");
                await Task.Delay(1100);
                await analytics.RefreshAsync(source, query, false);
                Check(ReferenceEquals(snapshot, Field<AnalyticsSnapshot>(analytics, "snapshot")),
                    "Unchanged analytics skip aggregation");

                // A query failure must revoke the previous snapshot and its export action until recovery.
                command.CommandText = "ALTER TABLE connections RENAME TO unavailable_connections";
                command.ExecuteNonQuery();
                try
                {
                    await analytics.RefreshAsync(source, query, true);
                    Check(Field<AnalyticsSnapshot?>(analytics, "snapshot") is null &&
                        Field<DataGridView>(analytics, "grid").Rows.Count == 0 &&
                        !Field<Button>(analytics, "export").Visible,
                        "Failed analytics refresh clears stale results and export actions");
                }
                finally
                {
                    command.CommandText = "ALTER TABLE unavailable_connections RENAME TO connections";
                    command.ExecuteNonQuery();
                }
                await analytics.RefreshAsync(source, query, true);
                Check(Field<AnalyticsSnapshot?>(analytics, "snapshot") is { Total: > 0 } &&
                    Field<Button>(analytics, "export").Enabled,
                    "Analytics and export recover after the database becomes readable");
                tabs.SelectedIndex = 3;
                var endpoints = tabs.SelectedTab!.Controls.OfType<EndpointView>().Single();
                await Until(() => !Field<bool>(endpoints, "loading"));
                var events = Field<List<EndpointRow>>(endpoints, "rows");
                await Task.Delay(2100);
                await endpoints.RefreshAsync(source, query, false);
                Check(ReferenceEquals(events, Field<List<EndpointRow>>(endpoints, "rows")),
                    "Unchanged endpoint pages skip decoding and grid replacement");
                tabs.SelectedIndex = 4;
                var readiness = tabs.SelectedTab!.Controls.OfType<ReadinessView>().Single();
                await Until(() => readiness.Snapshot is not null && !Field<bool>(readiness, "loading"));
                var cohorts = readiness.Snapshot!.Rows;
                var packets = readiness.Snapshot.Coverage.Sum(row => row.Packets);
                var health = Field<DataGridView>(readiness, "coverage");
                var healthRow = health.Rows[0];
                command.CommandText = "UPDATE metadata SET revision=revision+1;" +
                    "UPDATE capture_sessions SET packets=packets+1 WHERE id=(SELECT id FROM capture_sessions LIMIT 1)";
                command.ExecuteNonQuery();
                await Task.Delay(1100);
                await readiness.RefreshAsync(source, query, false);
                Check(ReferenceEquals(cohorts, readiness.Snapshot!.Rows) &&
                    readiness.Snapshot.Coverage.Sum(row => row.Packets) == packets + 1 && health.Rows[0] == healthRow,
                    "Readiness updates the existing coverage row without rebuilding unchanged cohorts");

                // Re-rank a changed cohort beside an untouched selection and observe actual grid mutations.
                var liveGrid = Field<DataGridView>(readiness, "grid");
                var properties = Field<PropertyInspector>(readiness, "details").Grid;
                DataGridViewRow Cohort(int number) => liveGrid.Rows.Cast<DataGridViewRow>().Single(row =>
                    row.Tag is ReadinessRow item && item.ServerName == $"case-{number}.migration.test");
                var partial = Cohort(9);
                var selectedCell = Cohort(2).Cells["Peer"];
                liveGrid.CurrentCell = selectedCell;
                var selectedObject = properties.SelectedObject;
                var added = 0;
                var removed = 0;
                var writes = 0;
                liveGrid.RowsAdded += (_, e) => added += e.RowCount;
                liveGrid.RowsRemoved += (_, e) => removed += e.RowCount;
                liveGrid.CellValueChanged += (_, _) => writes++;
                async Task UpdateCohorts(string sql)
                {
                    command.CommandText = "BEGIN IMMEDIATE; UPDATE metadata SET revision=revision+1," +
                        "observation_revision=revision+1;" + sql + "COMMIT;";
                    command.ExecuteNonQuery();
                    await readiness.RefreshAsync(source, query, true);
                    Check(liveGrid.CurrentCell == selectedCell && properties.SelectedObject == selectedObject,
                        "A readiness update preserves the selected cell and untouched evidence");
                }
                await UpdateCohorts("""
                    UPDATE connections SET group_name='',key_exchange='ECDHE_RSA',tls_name='TLS 1.2',
                        tls_version=771,state='hellos_observed',crypto_json=json_set(crypto_json,
                        '$.resumption','Server echoed session ID; resumption selected')
                        WHERE id=(SELECT min(id) FROM connections WHERE sni='case-9.migration.test');
                    UPDATE connections SET sni='case-9.migration.test'
                        WHERE id=(SELECT min(id) FROM connections WHERE sni='case-0.migration.test');
                    """);
                var mixed = (ReadinessRow)partial.Tag!;
                Check(liveGrid.Rows[0] == partial && added == 0 && removed == 0 && writes > 0 &&
                    mixed.UnknownKeys == mixed.Total - 1 &&
                    mixed.Count("Key establishment", "Session Resumed") == 1 &&
                    mixed.Count("Key establishment", "Incomplete Handshake") == mixed.UnknownKeys - 1 &&
                    partial.Cells["KeyReasons"].Value?.ToString() == "Incomplete Handshake, Session Resumed",
                    "Updated counts move the same row and distinguish resumed sessions from partial handshakes");

                // Insert and expire a cohort under an explicit sort without replacing the other rows.
                liveGrid.Sort(liveGrid.Columns["Peer"]!, System.ComponentModel.ListSortDirection.Descending);
                liveGrid.CurrentCell = selectedCell;
                selectedObject = properties.SelectedObject;
                liveGrid.FirstDisplayedScrollingRowIndex = 2;
                var top = liveGrid.Rows[liveGrid.FirstDisplayedScrollingRowIndex];
                await UpdateCohorts("""
                    UPDATE connections SET sni='zzz.refresh.test'
                        WHERE id=(SELECT min(id) FROM connections WHERE sni='case-0.migration.test');
                    """);
                Check(added == 1 && removed == 0 && liveGrid.SortedColumn?.Name == "Peer" &&
                    liveGrid.FirstDisplayedScrollingRowIndex == top.Index &&
                    liveGrid.Rows[0].Tag is ReadinessRow { ServerName: "zzz.refresh.test" },
                    "A new cohort respects the active column sort and scroll position");
                await UpdateCohorts("UPDATE connections SET sni='case-0.migration.test' WHERE sni='zzz.refresh.test';");
                Check(added == 1 && removed == 1 && Cohort(9) == partial, "Only the expired cohort is removed");
                writes = 0;
                await UpdateCohorts("");
                Check(writes == 0 && added == 1 && removed == 1, "An unrelated revision makes no grid changes");

                // Changing counts without adding properties keeps the selected inspector object in place.
                selectedCell = partial.Cells["Peer"];
                liveGrid.CurrentCell = selectedCell;
                selectedObject = properties.SelectedObject;
                await UpdateCohorts("""
                    UPDATE connections SET sni='case-9.migration.test'
                        WHERE id=(SELECT min(id) FROM connections WHERE sni='case-0.migration.test');
                    """);
                var root = properties.SelectedGridItem!;
                while (root.Parent is { } parent)
                    root = parent;
                Check(root.GridItems["Cohort"]!.GridItems["Observations"]!.Value?.ToString() ==
                    (mixed.Total + 1).ToString("N0"), "Selected evidence shows the live observation count");

                // Leaving an in-flight search cancels it without restarting the newly selected investigation.
                tabs.SelectedIndex = 0;
                await Until(() => !Field<bool>(window, "loading"));
                Field<TextBox>(window, "search").Text = "missing-refresh-regression.example";
                Field<System.Windows.Forms.Timer>(window, "debounce").Stop();
                Field<Button>(window, "refresh").PerformClick();
                var cancellation = Field<CancellationTokenSource>(window, "cancellation");
                tabs.SelectedIndex = 4;
                var generation = Field<int>(readiness, "generation");
                Check(cancellation.IsCancellationRequested, "Switching views cancels the connection search");
                await Until(() => Field<HashSet<Task>>(window, "operations").Count == 0);
                Check(Field<int>(readiness, "generation") == generation,
                    "The cancelled connection query does not restart readiness");

                // A rolling window expires observations even when the durable data revision stays unchanged.
                command.CommandText = "UPDATE connections SET sni='expiry.refresh.test',first_us=@first " +
                    "WHERE id=(SELECT min(id) FROM connections);" +
                    "UPDATE metadata SET revision=revision+1,observation_revision=revision+1";
                command.Parameters.AddWithValue("@first", DateTimeOffset.UtcNow.AddMinutes(-15).AddSeconds(5)
                    .ToUnixTimeMilliseconds() * 1000);
                command.ExecuteNonQuery();
                var timed = new ViewerSettings { AnalyticsMinutes = 15, AnalyticsRefreshSeconds = 1 };
                using var rolling = new AnalyticsView(timed, visual: false);
                using var expiring = new ReadinessView(timed);
                var scoped = query with
                {
                    Conditions =
                    [new(ObservationField.ServerName, FilterComparison.Equals, "expiry.refresh.test")]
                };
                await rolling.RefreshAsync(source, scoped, true);
                Check(Field<AnalyticsSnapshot>(rolling, "snapshot").Total == 1,
                    "The rolling window initially includes the expiring observation");
                await expiring.RefreshAsync(source, scoped, true);
                var cohortGrid = Field<DataGridView>(expiring, "grid");
                var evidenceGrid = Field<PropertyInspector>(expiring, "details").Grid;
                cohortGrid.CurrentCell = cohortGrid.Rows[0].Cells["Peer"];
                Check(evidenceGrid.SelectedObject is not null, "The expiring cohort displays its evidence");
                await Task.Delay(5100);
                await rolling.RefreshAsync(source, scoped, false);
                Check(Field<AnalyticsSnapshot>(rolling, "snapshot").Total == 0,
                    "Rolling-window expiration bypasses the unchanged-revision gate");
                await expiring.RefreshAsync(source, scoped, false);
                Check(expiring.Snapshot is { Total: 0 } && evidenceGrid.SelectedObject is null,
                    "Readiness clears the evidence when the last cohort expires");

                // Replacing a journal can reuse its revision and row IDs without reusing its evidence.
                Field<TextBox>(window, "search").Clear();
                await Until(() => !Field<System.Windows.Forms.Timer>(window, "debounce").Enabled &&
                    Field<HashSet<Task>>(window, "operations").Count == 0);
                command.Parameters.Clear();
                command.CommandText = """
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    WITH RECURSIVE samples(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM samples WHERE n<299)
                    INSERT INTO endpoint_events(id,run_id,timestamp_us,provider,kind,result,pid,peer,port,
                        protocol,cipher,certificate_id,detail_json,change_revision)
                    SELECT 'refresh-page-'||n,s.id,@now+n,'Refresh adapter','TLS','Completed',1234,'192.0.2.2',443,
                        'TLS 1.3','','','{}',(SELECT revision FROM metadata)
                    FROM (SELECT id FROM capture_sessions LIMIT 1) s CROSS JOIN samples;
                    """;
                command.Parameters.AddWithValue("@now", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000);
                command.ExecuteNonQuery();
                tabs.SelectedIndex = 3;
                await Until(() => Field<List<EndpointRow>>(endpoints, "rows").Count == 250 &&
                    !Field<bool>(endpoints, "loading"));
                Field<Button>(endpoints, "next").PerformClick();
                Field<Button>(endpoints, "next").PerformClick();
                Check(Page(endpoints) == 1,
                    "Rapid pagination clicks cannot append a duplicate endpoint cursor");
                await Until(() => Page(endpoints) == 1 &&
                    !Field<bool>(endpoints, "loading") && Field<List<EndpointRow>>(endpoints, "rows").Count > 0);
                Check(Field<Label>(endpoints, "Status").Text.Contains("Events · Page 2 · Provider Reports"),
                    "The endpoint summary follows the displayed page");
                tabs.SelectedIndex = 0;
                await Until(() => grid.RowCount == 250 && !Field<bool>(window, "loading") &&
                    Field<HashSet<Task>>(window, "operations").Count == 0);
                var original = Database.Read(source, query, default);
                Check(Database.ReadIfChanged(source, query, default, original.Stamp) is null,
                    "An unchanged connection journal skips decoding");
                Field<Button>(window, "next").PerformClick();
                await Until(() => Page(window) == 1 && !Field<bool>(window, "loading") &&
                    Field<HashSet<Task>>(window, "operations").Count == 0);
                var replacement = Path.Combine(output, "replacement.db");
                using (var replaced = new SqliteConnection($"Data Source={replacement};Pooling=False"))
                {
                    replaced.Open();
                    writer.BackupDatabase(replaced);
                    using var replace = replaced.CreateCommand();
                    replace.CommandText = "UPDATE metadata SET database_id=lower(hex(randomblob(16)));" +
                        "UPDATE connections SET sni='replacement.refresh.test';" +
                        "UPDATE endpoint_events SET provider='Replacement adapter'," +
                        "timestamp_us=timestamp_us+1000000000";
                    replace.ExecuteNonQuery();
                }
                writer.Close();
                File.Move(path, Path.Combine(output, "unavailable.db"));
                await endpoints.RefreshAsync(source, query, true);
                Field<Button>(window, "refresh").PerformClick();
                await Until(() => !Field<bool>(window, "loading") &&
                    Field<HashSet<Task>>(window, "operations").Count == 0);
                Check(Page(window) == 1 && Page(endpoints) == 1 &&
                    Field<Label>(endpoints, "Status").Text.StartsWith("Endpoint events unavailable."),
                    "Interrupted journal replacement leaves both historical views recoverable");
                File.Move(replacement, path, true);
                Check(Database.ReadStamp(source, default) is var replacedStamp &&
                    replacedStamp.Identity != original.Stamp.Identity &&
                    replacedStamp.Revision == original.Stamp.Revision,
                    "The replacement journal reuses the loaded observation revision");
                live.Checked = true;
                Field<Button>(window, "refresh").PerformClick();
                await Until(() => grid.RowCount == 250 && grid.Rows.Cast<DataGridViewRow>().All(row =>
                    row.Cells["Sni"].Value?.ToString()?.StartsWith("replacement.refresh.test") == true));
                live.Checked = false;
                Check(Database.ReadIfChanged(source, query, default, replacedStamp) is null,
                    "Live refresh loads a replacement journal and then resumes unchanged-revision caching");
                Check(Page(window) == 0 && !Field<Button>(window, "previous").Enabled,
                    "A replacement journal discards historical connection cursors after a failed query");
                await endpoints.RefreshAsync(source, query, true);
                Check(Page(endpoints) == 0 && !Field<Button>(endpoints, "previous").Enabled &&
                    Field<List<EndpointRow>>(endpoints, "rows") is { Count: 250 } replacementEvents &&
                    replacementEvents.All(row => row.Provider == "Replacement adapter"),
                    "A replacement journal discards historical endpoint cursors and loads its newest events");

                // Drilldown uses the original server name, including reports without ports and IPv6 addresses.
                using var evidence = new SqliteConnection($"Data Source={path};Pooling=False");
                evidence.Open();
                using var edit = evidence.CreateCommand();
                edit.CommandText = """
                    UPDATE connections SET sni=@sni,destination_address=@address,destination_port=@port,
                        tls_name='TLS 1.2',tls_version=771,crypto_json='{}',group_name='X25519',key_exchange='X25519'
                    WHERE id=(SELECT min(id) FROM connections);
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    """ + DatabaseSource.RebuildEvidenceColumns;
                using var drilldownReadiness = new ReadinessView(settings);
                using var drilldownPolicies = new PoliciesView(settings);
                var clicked = typeof(DataGridView).GetMethod("OnCellDoubleClick",
                    BindingFlags.Instance | BindingFlags.NonPublic)!;
                foreach (var (server, port) in new[]
                {
                    ("drilldown.example", 0), ("2001:db8::1", 0), ("2001:db8::1", 443)
                })
                {
                    edit.Parameters.Clear();
                    edit.Parameters.AddWithValue("@sni", server.Contains(':') ? "" : server);
                    edit.Parameters.AddWithValue("@address", server.Contains(':') ? server : "192.0.2.1");
                    edit.Parameters.AddWithValue("@port", port);
                    edit.ExecuteNonQuery();
                    var drilldownQuery = query with
                    {
                        Conditions = [new(ObservationField.ServerName, FilterComparison.Equals, server)]
                    };
                    foreach (var view in new InvestigationView[] { drilldownReadiness, drilldownPolicies })
                    {
                        await view.RefreshAsync(source, drilldownQuery, true);
                        if (view is PoliciesView)
                        {
                            var policyTable = Field<DataGridView>(view, "grid");
                            Check(policyTable.RowCount == 1, "The drilldown policy has an evaluated result");
                            policyTable.CurrentCell = policyTable.Rows[0].Cells[0];
                        }
                        var table = Field<DataGridView>(view, view is ReadinessView ? "grid" : "examples");
                        Check(table.RowCount == 1, $"{view.GetType().Name} loads the {server}:{port} observation");
                        if (view is PoliciesView policies)
                        {
                            PolicyExample? selected = null;
                            void Open(PolicyExample example) => selected = example;
                            policies.ExampleRequested += Open;
                            try { clicked.Invoke(table, [new DataGridViewCellEventArgs(0, 0)]); }
                            finally { policies.ExampleRequested -= Open; }
                            Check(selected is { RunId.Length: > 0, FlowId: > 0 } && selected.ServerName == server,
                                $"Policy examples navigate by capture and flow for {server}:{port}");
                            continue;
                        }
                        string? filtered = null;
                        void Selected(string value) => filtered = value;
                        view.FilterRequested += Selected;
                        try { clicked.Invoke(table, [new DataGridViewCellEventArgs(0, 0)]); }
                        finally { view.FilterRequested -= Selected; }
                        Check(filtered == server,
                            $"{view.GetType().Name} drills into the complete server name for port {port}");
                    }
                }

                // Repeated connections share one link while other hosts fill more than one page of the diagram.
                edit.Parameters.Clear();
                edit.CommandText = """
                    UPDATE connections SET sni='server-'||id||'.test',source_address='192.0.2.1',
                        destination_address='192.0.2.2';
                    UPDATE connections SET source_address='2001:db8::1',destination_address='192.0.2.2',
                        source_port=40000+id,sni='shared.test',transport='TCP',tls_name='TLS 1.3',destination_port=443,
                        group_name=CASE WHEN id=2 THEN 'X25519' ELSE 'X25519MLKEM768' END WHERE id BETWEEN 2 AND 61;
                    UPDATE connections SET destination_address='2001:db8::1' WHERE id=62;
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    """;
                edit.ExecuteNonQuery();
                tabs.SelectedTab = tabs.TabPages.Cast<TabPage>().Single(tab => tab.Text == "Paths");
                var paths = tabs.SelectedTab!.Controls.OfType<PathsView>().Single();
                var diagram = Descendants(paths).OfType<PathDiagram>().Single();
                await Until(() => !Field<bool>(paths, "loading"));
                Check(diagram.Selected is { Count: 60, KeyExchange: null, Key.Peer: "shared.test" },
                    "The diagram groups source ports and distinguishes mixed key exchanges");
                Field<Button>(paths, "next").PerformClick();
                await Until(() => !Field<bool>(paths, "loading"));
                Check(diagram.Selected is { Count: 1 } && Field<Button>(paths, "previous").Enabled,
                    "The next page reaches low-volume paths");
                Field<Button>(paths, "previous").PerformClick();
                await Until(() => !Field<bool>(paths, "loading"));
                void Key(Keys key) => typeof(PathDiagram).GetMethod("OnKeyDown",
                    BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(diagram, [new KeyEventArgs(key)]);
                Key(Keys.Left);
                await Until(() => !Field<bool>(paths, "loading"));
                Check(Field<PathPage>(diagram, "data") is { Paths: 2, Observations: 61 },
                    "Following a client address also finds it in the server role");
                Field<ComboBox>(paths, "sort").SelectedIndex = (int)PathOrder.Destination;
                await Until(() => !Field<bool>(paths, "loading"));
                Check(Field<PathPage>(diagram, "data").Paths == 2, "Reordering paths retains address focus");
                Key(Keys.Down);
                Key(Keys.Enter);
                await Until(() => tabs.SelectedIndex == 0 && grid.RowCount == 1 && !Field<bool>(window, "loading"));
                Check(Field<List<ConnectionRow>>(window, "rows").Single().Id == 62 &&
                    await window.ExportMatchingAsync(Path.Combine(output, "selected-path.csv"),
                        ReportKind.Connections) == 1, "A selected path scopes the grid and bulk export");
                Field<Button>(window, "backToPaths").PerformClick();
                await Until(() => !Field<bool>(paths, "loading"));
                Check(diagram.Selected?.Key.Peer == "server-62.test" &&
                    Field<PathPage>(diagram, "data").Observations == 61, "Returning preserves focus and selection");

                // Add more than a page of alternate routes, leaving the IPv6 path and direct services intact.
                edit.CommandText = """
                    UPDATE connections SET destination_address='10.10.0.'||((id-100)/2+1)
                        WHERE id BETWEEN 100 AND 301 AND id%2=0;
                    UPDATE connections SET source_address='10.10.0.'||((id-100)/2+1)
                        WHERE id BETWEEN 100 AND 301 AND id%2=1;
                    UPDATE connections SET tls_version=772,tls_name='TLS 1.3',state='hellos_observed',alert='',
                        encryption='AES_128_GCM',authentication='',key_exchange='X25519MLKEM768',
                        crypto_json='{"group_class":"Hybrid post-quantum","group_standardization":"Standardized",
                            "endpoint_confirmations":[{"local_role":"Client","success":true,"peer_verified":1,
                                "handshake_signature_id":2308,"authentication_class":"Post-quantum"}]}'
                        WHERE id BETWEEN 2 AND 62;
                    UPDATE connections SET tls_version=771,tls_name='TLS 1.2',key_exchange='ECDHE_RSA',
                        group_name='X25519',crypto_json='{"group_class":"Classical","ems_selected":1}'
                        WHERE id BETWEEN 2 AND 61;
                    UPDATE connections SET key_exchange='RSA',group_name='' WHERE id=2;
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    """ + DatabaseSource.RebuildEvidenceColumns;
                edit.ExecuteNonQuery();
                var mode = Field<Button>(paths, "mode");
                mode.PerformClick();
                await Until(() => !Field<bool>(paths, "loading"));
                var graph = Field<NetworkCanvas>(paths, "graph");
                var from = Field<ComboBox>(paths, "from");
                var to = Field<ComboBox>(paths, "to");
                var routes = Field<ComboBox>(paths, "route");
                var traceNext = Field<Button>(paths, "next");
                var traceBack = Field<Button>(paths, "previous");
                var topology = Field<CommunicationNetwork>(paths, "network");
                Check(graph.Visible && topology.Endpoints.Length == 104 && topology.Links.Count == 205,
                    "The network unifies roles and services across all pages and clears diagram address focus");
                from.SelectedItem = topology.Endpoints.Single(node => node.Address == "192.0.2.1");
                to.SelectedItem = topology.Endpoints.Single(node => node.Address == "192.0.2.2");
                await Until(() => !Field<bool>(paths, "tracing"));
                Check(routes.Items.Count == 101 && traceNext.Enabled && !traceBack.Enabled && graph.Links.Count == 199,
                    "The first trace page combines a direct link and 99 intermediate routes");
                traceNext.PerformClick();
                await Until(() => !Field<bool>(paths, "tracing"));
                Check(routes.Items.Count == 4 && !traceNext.Enabled && traceBack.Enabled && graph.Links.Count == 6,
                    "The final trace page includes all remaining routes");
                routes.SelectedIndex = 3;
                Check(graph.Links.Count == 2 && graph.Links.Any(link => link.Count == 60),
                    "An individual route shows just its two links, including the shared IPv6 service");
                var ratings = Field<Dictionary<LinkRating, LinkLabel>>(paths, "ratings");
                var weak = ratings[LinkRating.Weak];
                var authenticated = ratings[LinkRating.PqAuthenticated];
                Check(weak.Visible && weak.Text.Contains("Weak (1)") && !ratings[LinkRating.Classical].Visible &&
                    authenticated.Visible && (SystemInformation.HighContrast ||
                        weak.LinkColor != authenticated.LinkColor) && routes.Text.Contains("1 Weak"),
                    "The trace legend counts distinct links and flags the one weak hop in this route");
                ((IButtonControl)weak).PerformClick();
                Check(Field<ComboBox>(paths, "services").Text.Contains("Weak (1 of 60)") &&
                    Field<ComboBox>(paths, "services").Text.Contains("Static RSA"),
                    "Selecting Weak reveals one legacy selection within a high-volume service");
                Field<Button>(paths, "records").PerformClick();
                await Until(() => tabs.SelectedIndex == 0 && grid.RowCount == 60 && !Field<bool>(window, "loading"));
                Field<Button>(window, "backToPaths").PerformClick();
                await Until(() => !Field<bool>(paths, "loading") && !Field<bool>(paths, "tracing"));
                Check(graph.Links.Count == 2 && routes.SelectedIndex == 3 && Field<Button>(paths, "records").Visible,
                    "Opening link evidence and returning preserves the route page, endpoints and selected service");
                Field<Button>(paths, "swap").PerformClick();
                await Until(() => !Field<bool>(paths, "tracing"));
                Check(Field<NetworkEndpoint[][]>(paths, "traces").Length == 0 && !weak.Visible,
                    "Reversing a one-way trace finds no directed path");
                Field<CheckBox>(paths, "either").Checked = true;
                await Until(() => !Field<bool>(paths, "tracing"));
                Check(traceNext.Enabled && graph.Links.Count == 199, "Either Direction follows reversed links");
                Field<Button>(paths, "clear").PerformClick();
                Check(graph.Links.Count == 205 && from.SelectedIndex == 0 && to.SelectedIndex == 0,
                    "Clearing a trace restores the full network");
                mode.PerformClick();
                await Until(() => !Field<bool>(paths, "loading"));
                Field<ComboBox>(paths, "evidence").SelectedIndex = 1;
                await Until(() => !Field<bool>(paths, "loading"));
                Check(diagram.Selected is { Count: 300, Key.Reports: true, Key.LocalRole: "" },
                    "Reports without known roles remain separate from connections");
                Key(Keys.Enter);
                await Until(() => tabs.SelectedIndex == 3 && !Field<bool>(endpoints, "loading"));
                Check(Field<List<EndpointRow>>(endpoints, "rows").Count == 250,
                    "A report path opens paged endpoint telemetry");

                // Only a provider observed the last leg of this chain.
                edit.CommandText = """
                    UPDATE endpoint_events SET peer='api.test',
                        detail_json='{"role":"client","local_address":"192.0.2.2","remote_address":"192.0.2.9"}'
                        WHERE id='refresh-page-0';
                    UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                    """;
                edit.ExecuteNonQuery();
                Field<Button>(window, "backToPaths").PerformClick();
                await Until(() => !Field<bool>(paths, "loading"));
                mode.PerformClick();
                await Until(() => !Field<bool>(paths, "loading"));
                Field<ComboBox>(paths, "evidence").SelectedIndex = (int)NetworkEvidence.All;
                await Until(() => !Field<bool>(paths, "loading"));
                Field<CheckBox>(paths, "either").Checked = false;
                topology = Field<CommunicationNetwork>(paths, "network");
                from.SelectedItem = topology.Endpoints.Single(node => node.Address == "2001:db8::1");
                to.SelectedItem = topology.Endpoints.Single(node => node.Address == "192.0.2.9");
                await Until(() => !Field<bool>(paths, "tracing"));
                Check(graph.Links.Count == 2 && graph.Links.Any(link => link.Count == 60) &&
                    ratings[LinkRating.Unknown].Visible && weak.Visible,
                    "All Evidence joins captured connections to provider-only intermediate links");
                graph.SelectLink(graph.Links.Single(link => link.Evidence[0].Key.Reports));
                Field<Button>(paths, "records").PerformClick();
                await Until(() => tabs.SelectedIndex == 3 && !Field<bool>(endpoints, "loading"));
                Check(Field<List<EndpointRow>>(endpoints, "rows").Single().Id == "refresh-page-0",
                    "Opening a provider-only link selects its exact report");
            }
            catch (Exception error)
            {
                exit = 1;
                checks.Add(error.ToString());
            }
            finally
            {
                File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(new { exit, checks },
                    new JsonSerializerOptions { WriteIndented = true }));
                Console.WriteLine(string.Join(Environment.NewLine, checks));
                window.Close();
            }
        };
        Application.Run(window);
        return exit;
    }
}
