using System.Diagnostics;
using System.Text.Json;
using Cipherazzi.Data;
using Cipherazzi.Viewer;
using Microsoft.Data.Sqlite;

namespace Cipherazzi.UiTests;

internal static class Program
{
    internal const string KeyLogProbe = "CIPHERAZZI_TEST_KEYLOG_PROBE";

    [STAThread]
    private static int Main(string[] args)
    {
        if (Environment.GetEnvironmentVariable(KeyLogProbe) is { } probe)
        {
            File.WriteAllText(probe, Environment.GetEnvironmentVariable("SSLKEYLOGFILE") ?? "");
            return 0;
        }
        Application.SetHighDpiMode(args.Contains("--dpi-unaware") ? HighDpiMode.DpiUnaware : HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        SQLitePCL.Batteries_V2.Init();
        if (!SystemInformation.UserInteractive)
            UiLayout.ShowDialog = ShowTestDialog;
        if (args.FirstOrDefault() == "--refresh-ui")
            return RefreshUi.Run(args[1..]);
        if (args.FirstOrDefault() == "--configuration-ui")
            return Adversarial.Run(args[1..], configurationOnly: true);
        if (args.FirstOrDefault() == "--source-ui")
            return Adversarial.Run(args[1..], sourceOnly: true);
        if (args.FirstOrDefault() == "--httpspy-ui")
            return HttpSpyUi.Run(args[1..]);
        if (args.FirstOrDefault() == "--collector-ui")
            return CollectorUi.Run(args[1..]);
        if (args.FirstOrDefault() == "--protocol-ui")
            return ProtocolUi.Run(args[1..]);
        if (args.FirstOrDefault() == "--layout-audit")
            return LayoutAudit.Run(args[1..]);
        if (args.FirstOrDefault() == "--scroll-audit")
            return ScrollAudit.Run(args[1..]);
        if (args.FirstOrDefault() is "--migration-ui" or "--performance-ui")
            return MigrationUi.Run(args[1..], args[0] == "--performance-ui");
        var output = Path.GetFullPath(args[1]);
        Directory.CreateDirectory(output);
        var path = Path.Combine(output, "ui.db");
        long fixtureId, fixtureRows;
        string fixtureSni;
        var target = args.Length > 2 ? DatabaseSource.FromEnvironment(args[2], "CIPHERAZZI_CONNECTION") : null;
        using (var source = (SqliteConnection)DatabaseSource.Sqlite(args[0]).CreateConnection())
        using (var destination = new SqliteConnection($"Data Source={path}"))
        {
            source.Open();
            destination.Open();
            source.BackupDatabase(destination);
            using var command = destination.CreateCommand();
            command.CommandText = """
                PRAGMA foreign_keys=OFF;
                BEGIN IMMEDIATE;
                UPDATE metadata SET database_id=lower(hex(randomblob(16)));
                UPDATE capture_sessions SET id=@prefix||id;
                UPDATE connections SET run_id=@prefix||run_id,sni=substr(@prefix,1,8)||'-fixture-'||id||'.test',
                    last_us=@time+id+max(0,last_us-first_us),first_us=@time+id,
                    source_account='ui-Δuser',source_account_domain='LAB',source_account_sid='S-1-5-21-1-2-3-1001';
                UPDATE connection_certificates SET run_id=@prefix||run_id;
                UPDATE endpoint_events SET run_id=@prefix||run_id;
                COMMIT;
                """;
            command.Parameters.AddWithValue("@prefix", Guid.NewGuid().ToString("N"));
            command.Parameters.AddWithValue("@time", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000);
            command.ExecuteNonQuery();
            command.CommandText = """
                UPDATE connections SET crypto_json=json_patch(crypto_json,@pqc),
                    source_process='svchost.exe',source_path='C:\Windows\System32\svchost.exe',
                    source_service_name='Fixture Client Δ',destination_service_name='Fixture Server Ω',
                    destination_process='svchost.exe',destination_path='C:\Windows\System32\svchost.exe',
                    group_name='X25519MLKEM768',key_exchange='X25519MLKEM768',tls_name='TLS 1.3',tls_version=772,
                    cipher_name='TLS_AES_256_GCM_SHA384',selected_alpn=''
                WHERE id=(SELECT id FROM connections ORDER BY first_us DESC,id DESC LIMIT 1 OFFSET 10);
                UPDATE connections SET source_pid=412,source_process='',source_path='',
                    source_account='SYSTEM',source_account_domain='NT AUTHORITY',source_account_sid='S-1-5-18',
                    destination_pid=4,destination_process='',destination_path=''
                WHERE id=(SELECT id FROM connections ORDER BY first_us DESC,id DESC LIMIT 1 OFFSET 11);
                """ + DatabaseSource.RebuildEvidenceColumns;
            command.Parameters.AddWithValue("@pqc", PqcFixture);
            command.ExecuteNonQuery();
            command.CommandText = "SELECT id,sni FROM connections ORDER BY first_us DESC,id DESC LIMIT 1 OFFSET 10";
            using (var fixture = command.ExecuteReader())
            {
                Require(fixture.Read(), "The fixture has no selected negotiation.");
                fixtureId = fixture.GetInt64(0);
                fixtureSni = fixture.GetString(1);
            }
            command.CommandText = "SELECT count(*) FROM connections";
            fixtureRows = Convert.ToInt64(command.ExecuteScalar());
        }
        async Task Publish()
        {
            if (target is not null)
                while ((await Replication.SyncAsync(path, target, CancellationToken.None)).More) { }
        }
        if (target is not null)
        {
            Replication.InitializeAsync(target, CancellationToken.None).GetAwaiter().GetResult();
            Publish().GetAwaiter().GetResult();
        }
        // Both endpoints can use the same image while hosting different services.
        var serviceSource = target ?? DatabaseSource.Sqlite(path);
        var serviceQuery = new Query("Fixture Client Δ", "", false, PageCursor.Newest);
        var services = Database.Read(serviceSource, serviceQuery, default).Rows;
        Require(services.Count == 1 && services[0].Value("ClientServiceName") == "Fixture Client Δ" &&
            services[0].Value("ServerServiceName") == "Fixture Server Ω", "Service search lost endpoint identity.");
        var grouped = Insights.ReadAnalytics(serviceSource, serviceQuery, 0, "Server service name", 20, default);
        Require(grouped.Breakdown.Single().Name == "Fixture Server Ω", "Services were not grouped by display name.");

        // A protected kernel process and an unnamed service running as SYSTEM have different identities.
        var systemQuery = new Query("", "", false, PageCursor.Newest)
        {
            Conditions = [new(ObservationField.ServerProcess, FilterComparison.Equals, "System")]
        };
        var systemRows = Database.Read(serviceSource, systemQuery, default).Rows;
        Require(systemRows.Any(row => row.Process == "Unknown Process (412) / System (4)" &&
            row.Value("ServerProcess") == "System"), "The System process was lost or inferred from an account.");
        var systemGroup = Insights.ReadAnalytics(serviceSource, systemQuery, 0, "Server process", 20, default);
        Require(systemGroup.Breakdown.Single().Name == "System", "System was missing from process analytics.");

        var settings = new ViewerSettings
        {
            Theme = "Light",
            AnalyticsMinutes = 0,
            PersistencePath = Path.Combine(output, "Viewer.config")
        };
        using var window = new MainForm(target ?? DatabaseSource.Sqlite(path), settings)
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000)
        };
        var exit = 0;
        var livePrefix = "live-" + Guid.NewGuid().ToString("N")[..8] + "-";
        window.Shown += async (_, _) =>
        {
            try
            {
                var controls = Descendants(window).ToList();
                var grid = controls.OfType<DataGridView>().Single(c => c.Name == "ConnectionsGrid");
                var live = controls.OfType<CheckBox>().Single(c => c.Text == "&Live");
                var refresh = controls.OfType<Button>().Single(c => c.Text == "&Refresh");
                var search = controls.OfType<TextBox>().Single(c => c.PlaceholderText.Length != 0);
                var details = controls.OfType<PropertyInspector>().Single(c =>
                    c.AccessibleName == "Selected Observation Details");
                await Until(() => grid.RowCount == 250 && refresh.Enabled);
                window.ClientSize = new Size(1000, 650);
                window.PerformLayout();
                var visibleRows = grid.DisplayedRowCount(false);
                var rowHeight = grid.RowTemplate.Height;
                var gridHeight = grid.Height;
                Require(details.Grid.Height >= details.Font.Height * 3,
                    "The compact overview leaves no room to inspect observation properties.");
                Save(window, Path.Combine(output, "compact-light.png"));
                grid.CurrentCell = grid.Rows[10].Cells[0];
                grid.FirstDisplayedScrollingRowIndex = 5;
                grid.HorizontalScrollingOffset = 180;
                var horizontal = grid.HorizontalScrollingOffset;
                var selected = grid.CurrentRow!.Cells["Sni"].Value!.ToString();
                await Until(() => details.Summary.StartsWith(selected!));
                var sniProperty = System.ComponentModel.TypeDescriptor.GetProperties(details.Grid.SelectedObject!)
                    .Cast<System.ComponentModel.PropertyDescriptor>().Single(item => item.Category == "Connection" &&
                        item.DisplayName == "SNI");
                Require(sniProperty.GetValue(details.Grid.SelectedObject)?.ToString() == selected,
                    "The property grid retained values from the previous row.");
                var descriptor = (System.ComponentModel.ICustomTypeDescriptor)details.Grid.SelectedObject!;
                var descriptors = descriptor.GetProperties();
                Require(ReferenceEquals(descriptors, descriptor.GetProperties()) &&
                    ReferenceEquals(descriptors, descriptor.GetProperties(null)),
                    "An unchanged inspector snapshot rebuilt its property descriptors.");
                var identityProperties = System.ComponentModel.TypeDescriptor
                    .GetProperties(details.Grid.SelectedObject!)
                    .Cast<System.ComponentModel.PropertyDescriptor>()
                    .ToDictionary(item => (item.Category, item.DisplayName));
                string expectedComputer;
                using (var journal = new SqliteConnection($"Data Source={path}"))
                {
                    journal.Open();
                    using var command = journal.CreateCommand();
                    command.CommandText = """
                        SELECT s.computer_name FROM connections c JOIN capture_sessions s ON s.id=c.run_id
                        WHERE c.id=(SELECT id FROM connections ORDER BY first_us DESC,id DESC LIMIT 1 OFFSET @index)
                        """;
                    command.Parameters.AddWithValue("@index", grid.CurrentRow.Index);
                    expectedComputer = command.ExecuteScalar()?.ToString() ?? "";
                }
                Require(identityProperties[("Processes", "Client Service Name")].GetValue(details.Grid.SelectedObject)?
                    .ToString() == "Fixture Client Δ" &&
                    identityProperties[("Processes", "Server Service Name")].GetValue(details.Grid.SelectedObject)?
                    .ToString() == "Fixture Server Ω", "Service names were not displayed beside the process details.");
                Require(identityProperties[("Processes", "Client Owner")].GetValue(details.Grid.SelectedObject)?
                    .ToString() == "LAB\\ui-Δuser" && identityProperties[("Connection", "Collector Computer")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == expectedComputer,
                    $"Process account or computer details were not displayed: owner=" +
                    $"{identityProperties[("Processes", "Client Owner")].GetValue(details.Grid.SelectedObject)}, " +
                    $"computer={identityProperties[("Connection", "Collector Computer")]
                        .GetValue(details.Grid.SelectedObject)}, " +
                    $"expected computer={expectedComputer}.");
                Require(grid.CurrentRow!.Cells["GroupClass"].Value?.ToString() == "Hybrid post-quantum" &&
                    grid.CurrentRow.Cells["GroupComponents"].Value?.ToString() == "X25519, ML-KEM-768" &&
                    grid.CurrentRow.Cells["NegotiationStages"].Value?.ToString() == "4",
                    "PQC classification and stage columns were not populated.");

                // Compare the recorded summary lists with the numeric extensions on each hello.
                const string clientExtensions = "Server Name (0x0000), Supported Groups (0x000A), " +
                    "Signature Algorithms (0x000D), ALPN (0x0010), GREASE (0x0A0A), 0xBEEF, " +
                    "Certificate Compression (0x001B), Supported Versions (0x002B), Key Share (0x0033)";
                const string serverExtensions = "Key Share (0x0033), Supported Versions (0x002B)";
                Require(identityProperties[("Negotiation 03 · ClientHello", "Extension IDs")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == clientExtensions &&
                    identityProperties[("Negotiation 04 · ServerHello", "Extension IDs")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == serverExtensions,
                    "The inspector lost extension names, unknown IDs or wire order.");

                // Distinguish incomplete, unrecognized, absent, encrypted and irrelevant evidence in both views.
                foreach (var (column, expected) in new[]
                {
                    ("ClientExtensions", clientExtensions), ("ServerExtensions", serverExtensions),
                    ("Ticket", "Not Observed"), ("AlertLevel", "Unknown"), ("EmsOffered", "Not Present"),
                    ("SelectedAlpn", "Hidden (Encrypted)"), ("Ems", "Not Applicable")
                })
                {
                    var field = ColumnDefinitions.All.Single(item => item.Name == column);
                    var property = identityProperties[(field.Category, field.Caption)];
                    Require(grid.CurrentRow.Cells[column].Value?.ToString() == expected &&
                        property.GetValue(details.Grid.SelectedObject)?.ToString() == expected,
                        $"The grid and inspector did not both show {expected} for {column}.");
                }
                Require(grid.CurrentRow.Cells["SshVisibility"].Value?.ToString() == "Not Applicable",
                    "An SSH-only field was shown as missing on a QUIC connection.");
                Require(grid.CurrentRow.Cells["Transport"].Value?.ToString() == "QUIC" &&
                    grid.CurrentRow.Cells["Confirmation"].Value?.ToString() == "Endpoint confirmed completion" &&
                    identityProperties[("Endpoint Evidence 1", "Peer Handshake Signature")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == "mldsa44" &&
                    identityProperties[("Endpoint Evidence 1", "Local Handshake Signature")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == "mldsa65",
                    "QUIC transport or endpoint authentication evidence was not displayed.");
                Require(identityProperties[("Negotiation 01 · ClientHello", "Certificate Signature IDs")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == "Not Present",
                    "A captured empty list was treated as missing evidence.");
                Require(identityProperties[("Negotiation 01 · ClientHello", "Key Shares")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == "x25519 (0x001D) (32 Bytes)" &&
                    identityProperties[("Negotiation 03 · ClientHello", "Key Shares")]
                    .GetValue(details.Grid.SelectedObject)?.ToString() == "X25519MLKEM768 (0x11EC) (1216 Bytes)",
                    "The inspector did not preserve distinct key shares across the retry.");
                var firstVisible = grid.Rows[5].Cells["Sni"].Value!.ToString();
                var watch = Stopwatch.StartNew();
                Insert(path, 1, livePrefix);
                await Publish();
                await Until(() => grid.Rows[0].Cells["Sni"].Value?.ToString() == $"{livePrefix}1.test");
                var latency = watch.Elapsed.TotalMilliseconds;
                Require(grid.CurrentRow?.Cells["Sni"].Value?.ToString() == selected,
                    "Streaming changed the selected connection.");
                Require(grid.Rows[grid.FirstDisplayedScrollingRowIndex].Cells["Sni"].Value?.ToString() == firstVisible,
                    "Streaming moved the reader's vertical position.");
                Require(grid.HorizontalScrollingOffset == horizontal,
                    $"Streaming moved horizontal scrolling from {horizontal} to {grid.HorizontalScrollingOffset}.");

                // Updating evidence must preserve the selected property within its negotiation stage.
                var root = details.Grid.SelectedGridItem;
                while (root?.Parent is { } parent)
                    root = parent;
                var propertyMenu = details.Grid.ContextMenuStrip!;
                propertyMenu.Items.Cast<ToolStripItem>().Single(item => item.Text == "&Expand All").PerformClick();
                Require(root!.GridItems.Cast<GridItem>().Where(item => item.GridItemType == GridItemType.Category)
                    .All(item => item.Expanded), "Expand all left evidence categories collapsed.");
                propertyMenu.Items.Cast<ToolStripItem>().Single(item => item.Text == "&Collapse All").PerformClick();
                Require(root.GridItems.Cast<GridItem>().Where(item => item.GridItemType == GridItemType.Category)
                    .All(item => !item.Expanded), "Collapse all left evidence categories expanded.");
                var stageCategory = root!.GridItems.Cast<GridItem>().Single(item =>
                    item.Label == "Negotiation 01 · ClientHello");
                stageCategory.Expanded = true;
                details.Grid.SelectedGridItem = stageCategory.GridItems.Cast<GridItem>().Single(item =>
                    item.Label == "Key Shares");
                using (var update = new SqliteConnection($"Data Source={path}"))
                {
                    update.Open();
                    using var command = update.CreateCommand();
                    command.CommandText = """
                        BEGIN IMMEDIATE;
                        UPDATE metadata SET revision=revision+1,observation_revision=revision+1;
                        UPDATE connections SET crypto_json=json_set(crypto_json,'$.negotiation_stages_dropped',2,
                            '$.negotiation_history_truncated',json('true')),
                            change_revision=(SELECT revision FROM metadata) WHERE id=@id;
                        """ + DatabaseSource.RebuildEvidenceColumns + "COMMIT;";
                    command.Parameters.AddWithValue("@id", fixtureId);
                    command.ExecuteNonQuery();
                }
                await Publish();
                await Until(() => grid.CurrentRow?.Cells["NegotiationTruncated"].Value?.ToString() == "Yes");
                Require(details.Grid.SelectedGridItem?.Label == "Key Shares" &&
                    details.Grid.SelectedGridItem.Parent?.Label == "Negotiation 01 · ClientHello",
                    "Refreshing evidence moved the property selection to a different negotiation stage.");
                Save(window, Path.Combine(output, "pqc-evidence.png"));

                // Exercise pause, manual refresh, resume, and replacement while a live watcher is active.
                live.Checked = false;
                await Task.Delay(350);
                Insert(path, 2, livePrefix);
                await Publish();
                await Task.Delay(600);
                Require(grid.Rows[0].Cells["Sni"].Value?.ToString() == $"{livePrefix}1.test",
                    "Pause did not stop updates.");
                refresh.PerformClick();
                await Until(() => grid.Rows[0].Cells["Sni"].Value?.ToString() == $"{livePrefix}2.test");
                live.Checked = true;
                Insert(path, 3, livePrefix);
                await Publish();
                await Until(() => grid.Rows[0].Cells["Sni"].Value?.ToString() == $"{livePrefix}3.test");
                search.Text = "no-match-ui-check";
                Require(grid.RowCount == 0, "A changed filter retained stale rows.");
                await Until(() => grid.RowCount == 0 && details.Summary.StartsWith("No Matching Observations"));
                var processKey = typeof(MainForm).GetMethod("ProcessCmdKey",
                    System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
                bool Shortcut(Keys keys) => (bool)processKey.Invoke(window,
                    [Message.Create(window.Handle, 0, 0, 0), keys])!;
                Require(Shortcut(Keys.Control | Keys.F) && search.ContainsFocus &&
                    search.SelectionLength == search.TextLength,
                    "Ctrl+F did not focus and select the current search.");
                Require(Shortcut(Keys.Escape) && search.TextLength == 0,
                    "Escape did not clear the focused search.");
                Require(!Shortcut(Keys.Escape), "An empty search consumed Escape.");
                await Until(() => grid.RowCount == 250);
                search.Text = livePrefix.ToUpperInvariant();
                await Until(() => grid.RowCount == 3);
                search.Clear();
                await Until(() => grid.RowCount == 250);

                // Change the real modal settings dialog and verify startup configuration round-trips.
                var configure = controls.OfType<Button>().Single(c => c.Text == "&Options…");
                void Configure(bool apply)
                {
                    using var automation = new System.Windows.Forms.Timer { Interval = 50 };
                    automation.Tick += (_, _) =>
                    {
                        var dialog = Application.OpenForms.OfType<SettingsDialog>().FirstOrDefault();
                        if (dialog is null)
                            return;
                        automation.Stop();
                        var children = Descendants(dialog).ToList();
                        children.OfType<ComboBox>().Single().SelectedItem = apply ? "Dark" : "Light";
                        children.OfType<CheckBox>().Single(control => control.Text == "&Save as User Defaults")
                            .Checked = false;
                        children.OfType<NumericUpDown>().Single(c => c.AccessibleName == "Rows per Page").Value = 150;
                        var columns = children.OfType<CheckedListBox>().Single();
                        columns.SetItemChecked(settings.Columns.FindIndex(column => column.Name == "Time"), false);
                        if (apply)
                        {
                            // Applying a filtered column list must preserve edits to fields outside the search results.
                            children.OfType<TextBox>().Single(control => control.AccessibleName == "Find Columns")
                                .Text = "truncated";
                            var index = Enumerable.Range(0, columns.Items.Count).Single(index =>
                                columns.Items[index].ToString()!.StartsWith("Stage History Truncated"));
                            columns.SetItemChecked(index, true);
                        }
                        Save(dialog, Path.Combine(output, apply ? "settings.png" : "settings-dark.png"));
                        children.OfType<Button>().Single(c => c.Text == (apply ? "&Apply" : "Cancel")).PerformClick();
                    };
                    automation.Start();
                    configure.PerformClick();
                }
                Configure(true);
                await Until(() => grid.RowCount == 150 && refresh.Enabled);
                Require(!grid.Columns["Time"]!.Visible && grid.Columns["NegotiationTruncated"]!.Visible &&
                    settings.Theme == "Dark" && UiTheme.Dark,
                    "Column or theme settings were not applied.");
                Configure(false);
                Require(settings.Theme == "Dark", "Cancel changed the active settings.");
                search.Text = fixtureSni;
                await Until(() => grid.RowCount == 1 && details.Summary.StartsWith(selected!));
                window.ClientSize = new Size(1440, 900);
                grid.FirstDisplayedScrollingColumnIndex = grid.Columns["GroupClass"]!.Index;
                root = details.Grid.SelectedGridItem;
                while (root?.Parent is { } parent)
                    root = parent;
                var pqcCategory = root!.GridItems.Cast<GridItem>().Single(item => item.Label == "PQC Evidence");
                pqcCategory.Expanded = true;
                details.Grid.SelectedGridItem = pqcCategory.GridItems.Cast<GridItem>().Single(item =>
                    item.Label == "Group Components");
                Save(window, Path.Combine(output, "pqc-dark.png"));

                // Recover an empty search through the visible action and resume the normal investigation.
                search.Text = "no-match-empty-action-check";
                await Until(() => grid.RowCount == 0 && refresh.Enabled && Descendants(grid).OfType<Label>()
                    .Any(label => label.Visible && label.Text == "No Matching Connections"));
                Descendants(grid).OfType<Button>().Single(button => button.Visible && button.Text == "Clear Filters")
                    .PerformClick();
                await Until(() => grid.RowCount == 150 && refresh.Enabled);
                var configPath = Path.Combine(output, "defaults.config");
                settings.Save(configPath);
                var loaded = ViewerSettings.Load(configPath);
                Require(loaded.Theme == "Dark" && loaded.PageSize == 150 &&
                    loaded.Columns.SequenceEqual(settings.Columns), "Configuration did not round-trip.");
                File.WriteAllText(Path.Combine(output, "invalid.config"),
                    "<cipherazzi><viewer theme='Light' pageSize='1'/></cipherazzi>");
                Require(ViewerSettings.Load(Path.Combine(output, "invalid.config")).Warning is not null,
                    "Invalid configuration was silently accepted.");
                var propertyRoot = details.Grid.SelectedGridItem;
                while (propertyRoot?.Parent is { } parent)
                    propertyRoot = parent;
                var categories = propertyRoot?.GridItems.Cast<GridItem>().Where(item =>
                    item.GridItemType == GridItemType.Category).Select(item => item.Label).ToArray() ?? [];
                Require(categories.Contains("Server Selection"),
                    $"The inspector has no categories (sort={details.Grid.PropertySort}).");
                var tabs = controls.OfType<TabControl>().Single(tabControl =>
                    tabControl.AccessibleName == "Workspace Views");
                var viewButton = controls.OfType<Button>().Single(button => button.AccessibleName == "Column Views");
                CheckColumnViews(window, grid, viewButton, settings, output);
                for (var index = 1; index <= 3; ++index)
                {
                    tabs.SelectedIndex = index;
                    await Task.Delay(900);
                    Require(viewButton.Visible == (index != 1), "Column views should only appear for tables.");
                    Require(!Descendants(tabs.TabPages[index]).OfType<Label>().Any(label =>
                        label.Text.Contains("unavailable", StringComparison.OrdinalIgnoreCase)),
                        "A new workspace tab could not load.");
                    if (index == 2)
                    {
                        ViewCommand(viewButton.ContextMenuStrip!, "Handshake Latency").PerformClick();
                        Descendants(tabs.TabPages[index]).OfType<ComboBox>()
                            .Single(control => control.AccessibleName == "Analytics Grouping")
                            .SelectedItem = "Transport";
                        var table = Descendants(tabs.TabPages[index]).OfType<DataGridView>().Single();
                        Require(!table.Columns["Percent"]!.Visible && table.Columns["Mean"]!.DisplayIndex == 1,
                            "The Analytics preset did not switch fields independently.");
                        await Until(() => table.RowCount > 0 && table.Rows.Cast<DataGridViewRow>().Sum(row =>
                            Convert.ToInt64(row.Cells["Count"].Value)) == fixtureRows + 3);
                        Require(table.RowCount > 0 && table.Rows.Cast<DataGridViewRow>().Sum(row =>
                            Convert.ToInt64(row.Cells["Count"].Value)) == fixtureRows + 3,
                            "Analytics only aggregated the current page.");
                        Require(table.Columns.Cast<DataGridViewColumn>().All(column => column.Width >=
                            TextRenderer.MeasureText(column.HeaderText, table.Font).Width + 8),
                            "An analytics header was clipped.");

                        // A quick column toggle must retain the adjusted width at the current display scale.
                        table.Columns["Name"]!.Width = 480;
                        ViewCommand(viewButton.ContextMenuStrip!, "Show Columns").DropDownItems
                            .OfType<ToolStripMenuItem>().Single(item => item.Text == "Share (%)").PerformClick();
                        using var reopened = new AnalyticsView(ViewerSettings.Load(settings.PersistencePath), false);
                        var restored = Descendants(reopened).OfType<DataGridView>().Single();
                        Require(restored.Columns["Percent"]!.Visible && restored.Columns["Mean"]!.DisplayIndex == 1 &&
                            Math.Abs(restored.Columns["Name"]!.Width - 480) <= 1,
                            "Analytics lost the customized preset or applied the display scale twice.");
                    }
                    Save(window, Path.Combine(output, $"tab-{index}.png"));
                }
                tabs.SelectedIndex = 4;
                var readiness = Descendants(tabs.SelectedTab!).OfType<ReadinessView>().Single();
                var cohorts = Descendants(readiness).OfType<DataGridView>().Single(t => t.Name == "ReadinessGrid");
                var grouping = Descendants(readiness).OfType<ComboBox>()
                    .Single(c => c.AccessibleName == "Readiness Grouping");
                await Until(() => readiness.Snapshot is not null);
                ViewCommand(viewButton.ContextMenuStrip!, "PQC Readiness").DropDownItems
                    .OfType<ToolStripMenuItem>().Single(item => item.Text == "Evidence Gaps").PerformClick();
                grouping.SelectedItem = "Collector computer";
                await Until(() => readiness.Snapshot is not null && !cohorts.Columns["Application"]!.Visible);
                ViewCommand(cohorts.Columns["Total"]!.HeaderCell.ContextMenuStrip!, "Show Columns").DropDownItems
                    .OfType<ToolStripMenuItem>().Single(item => item.Text == "Transport").PerformClick();
                grouping.SelectedItem = "Client application";
                await Until(() => readiness.Snapshot is not null && cohorts.Columns["Application"]!.Visible);
                Require(cohorts.Columns["KeyReasons"]!.Visible && cohorts.Columns["Transport"]!.Visible &&
                    cohorts.Columns["Peer"]!.Visible && !cohorts.Columns["PqKey"]!.Visible,
                    "Editing a grouped view lost fields that were temporarily hidden.");
                tabs.SelectedIndex = 0;
                Require(grid.Columns["ClientServiceName"]!.Visible && grid.Columns["Cipher"]!.Visible,
                    "Switching tabs changed the selected connection view.");
                window.ClientSize = new Size(1440, 900);
                Save(window, Path.Combine(output, "streaming.png"));
                window.ClientSize = new Size(1000, 650);
                await Task.Delay(150);
                Save(window, Path.Combine(output, "compact.png"));
                window.Font = new Font("Segoe UI", 12);
                window.ClientSize = new Size(1600, 1050);
                await Task.Delay(150);
                Save(window, Path.Combine(output, "large-text.png"));
                for (var index = 1; index <= 3; ++index)
                {
                    tabs.SelectedIndex = index;
                    await Task.Delay(150);
                    Save(window, Path.Combine(output, $"tab-{index}-large-text.png"));
                }
                tabs.SelectedIndex = 0;
                window.Scale(new SizeF(1.5f, 1.5f));
                await Task.Delay(150);
                Save(window, Path.Combine(output, "scaled-layout.png"));

                using var dialog = new ConnectionDialog(null)
                {
                    ShowInTaskbar = false,
                    StartPosition = FormStartPosition.Manual,
                    Location = new Point(-20000, -20000)
                };
                UiTheme.Apply(dialog, settings.Theme);
                dialog.ShowOwned(window);
                var provider = Descendants(dialog).OfType<ComboBox>().Single();
                for (var index = 0; index < 3; ++index)
                {
                    provider.SelectedIndex = index;
                    await Task.Delay(100);
                    Save(dialog, Path.Combine(output, $"connection-{index}.png"));
                }
                dialog.Font = new Font("Segoe UI", 12);
                await Task.Delay(100);
                Save(dialog, Path.Combine(output, "connection-large-text.png"));
                dialog.Close();

                // Connect through the form so provider fields and authentication options reach the database.
                using var connectionDialog = new ConnectionDialog(target ?? DatabaseSource.Sqlite(path))
                {
                    ShowInTaskbar = false,
                    StartPosition = FormStartPosition.Manual,
                    Location = new Point(-20000, -20000)
                };
                connectionDialog.ShowOwned(window);
                var connect = Descendants(connectionDialog).OfType<Button>().Single(c => c.Text == "&Connect");
                connect.PerformClick();
                Require(!connect.Enabled, "Connecting did not show a busy state.");
                await Until(() => connectionDialog.Source is not null);
                Require(connectionDialog.Source!.Provider == (target?.Provider ?? DatabaseProvider.Sqlite),
                    "The connection dialog selected the wrong provider.");
                connectionDialog.Close();

                // Closing during startup and analytics must drain callbacks before disposing the window.
                using var closingWindow = new MainForm(target ?? DatabaseSource.Sqlite(path), settings)
                {
                    ShowInTaskbar = false,
                    StartPosition = FormStartPosition.Manual,
                    Location = new Point(-20000, -20000)
                };
                var closed = false;
                var disabledWhileVisible = false;
                closingWindow.FormClosed += (_, _) => closed = true;
                closingWindow.EnabledChanged += (_, _) =>
                    disabledWhileVisible |= closingWindow.Visible && !closingWindow.Enabled;
                closingWindow.ShowOwned(window);
                Descendants(closingWindow).OfType<TabControl>().Single(tabControl =>
                    tabControl.AccessibleName == "Workspace Views").SelectedIndex = 2;
                await Task.Delay(25);
                closingWindow.Close();
                Require(!closingWindow.Visible && !disabledWhileVisible,
                    "Closing left a disabled workspace on screen while queries stopped.");
                await Until(() => closed);
                File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(new
                {
                    streaming_latency_ms = latency,
                    selection_preserved = true,
                    scroll_preserved = true,
                    provider = target?.Provider.ToString() ?? "Sqlite",
                    pause_resume = true,
                    manual_refresh_while_paused = true,
                    live_filtering = true,
                    database_dialogs = 3,
                    dark_mode = true,
                    configurable_columns = true,
                    configuration_roundtrip = true,
                    searchable_columns = true,
                    empty_result_action = true,
                    property_categories = categories.Length,
                    analytics_whole_scope = true,
                    connection_dialog_connect = true,
                    process_account_properties = true,
                    quic_transport = true,
                    endpoint_authentication = true,
                    close_during_queries = true,
                    compact_visible_rows = visibleRows,
                    connection_row_height = rowHeight,
                    compact_grid_height = gridHeight,
                    layout_bounds = true,
                    analytics_headers_visible = true,
                    large_text_all_views = true,
                    collector_computer = true,
                    pqc_columns = true,
                    negotiation_stages = true,
                    negotiation_selection_preserved = true,
                    negotiation_truncation = true
                }, new JsonSerializerOptions { WriteIndented = true }));
            }
            catch (Exception error)
            {
                exit = 1;
                File.WriteAllText(Path.Combine(output, "failure.txt"), error.ToString());
            }
            finally { window.Close(); }
        };
        Application.Run(window);
        return exit;
    }

    private const string PqcFixture = """
        {
          "transport":"QUIC","quic_version":1798521807,"quic_original_dcid":"1234567812345678",
          "ems_offered":0,"session_ticket_offered":null,"alert_level":99,
          "handshake_confirmation":"Endpoint confirmed completion",
          "endpoint_confirmations":[{"event_id":"ui-endpoint","provider":"UI endpoint adapter",
            "timestamp_us":1790956000040000,"pid":1234,"process_started_us":1790955000000000,
            "local_role":"Client","success":true,"match":"Exact socket and process lifetime",
            "peer_verified":1,"handshake_signature_id":2308,"handshake_signature":"mldsa44",
            "local_handshake_signature_id":2309,"local_handshake_signature":"mldsa65",
            "local_authentication_class":"Post-quantum",
            "authentication_class":"Post-quantum","selected_alpn":"h3","server_certificates":[],
            "client_certificates":[]}],
          "group_class":"Hybrid post-quantum","group_standardization":"Standardized",
          "group_components":["X25519","ML-KEM-768"],"group_reference":"RFC10024",
          "client_extensions":"0x0000, 0x000A, 0x000D, 0x0010, 0x0A0A, 0xBEEF, 0x001B, 0x002B, 0x0033",
          "server_extensions":"0x0033, 0x002B",
          "classification_rule_version":1,"negotiation_stages_dropped":0,"negotiation_history_truncated":false,
          "negotiation_stages":[
            {"type":"ClientHello","ordinal":1,"timestamp_us":1790956000000000,"handshake_bytes":240,
             "legacy_version":771,"ech_offered":false,"sni":"pqc-fixture.test","alpn":["h2"],
             "offered_version_ids":[772,771],"cipher_ids":[4866,4865],"group_ids":[4588,29],
             "signature_ids":[2052,1027],"certificate_signature_ids":[],
             "extension_ids":[0,10,13,16,2570,48879,27,43,51],"key_shares":[{"group_id":29,"bytes":32}]},
            {"type":"HelloRetryRequest","ordinal":2,"timestamp_us":1790956000010000,"handshake_bytes":84,
             "legacy_version":771,"selected_version":772,"cipher_id":4866,"selected_group_id":4588,
             "extension_ids":[43,51],"key_shares":[]},
            {"type":"ClientHello","ordinal":3,"timestamp_us":1790956000020000,"handshake_bytes":1424,
             "legacy_version":771,"ech_offered":false,"sni":"pqc-fixture.test","alpn":["h2"],
             "offered_version_ids":[772,771],"cipher_ids":[4866,4865],"group_ids":[4588,29],
             "signature_ids":[2052,1027],"certificate_signature_ids":[],
             "extension_ids":[0,10,13,16,2570,48879,27,43,51],"key_shares":[{"group_id":4588,"bytes":1216}]},
            {"type":"ServerHello","ordinal":4,"timestamp_us":1790956000030000,"handshake_bytes":1212,
             "legacy_version":771,"selected_version":772,"cipher_id":4866,"selected_group_id":4588,
             "extension_ids":[51,43],"key_shares":[{"group_id":4588,"bytes":1120}]}
          ]
        }
        """;

    private static ToolStripMenuItem ViewCommand(ContextMenuStrip menu, string text)
    {
        // Populate the real menu without displaying a floating popup on the user's desktop.
        typeof(ContextMenuStrip).GetMethod("OnOpening",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .Invoke(menu, [new System.ComponentModel.CancelEventArgs()]);
        return menu.Items.OfType<ToolStripMenuItem>().Single(item =>
            item.Text == text.Replace("&", "&&") || item.Text?.Replace("&", "") == text);
    }

    private static void CheckColumnViews(Form window, DataGridView grid, Button button, ViewerSettings settings,
        string output)
    {
        // Exercise a preset that hides the focused column, then capture a resized and reordered layout.
        var menu = button.ContextMenuStrip!;
        grid.CurrentCell = grid.Rows[4].Cells["Findings"];
        ViewCommand(menu, "Process and Service Ownership").PerformClick();
        Require(grid.CurrentRow?.Index == 4 && grid.CurrentCell!.Visible &&
            grid.Columns["ClientServiceName"]!.Visible && !grid.Columns["Findings"]!.Visible,
            "A column change lost selection or kept the hidden cell active.");
        var service = grid.Columns["ClientServiceName"]!;
        service.DisplayIndex = 0;
        service.Width = 420;
        const string name = "Services & TLS Δ";
        Exception? failure = null;
        window.BeginInvoke(() =>
        {
            var editor = Application.OpenForms.OfType<SettingsDialog>().Single();
            try
            {
                var controls = Descendants(editor).ToList();
                controls.OfType<TextBox>().Single(c => c.AccessibleName == "View Name").Text = name;
                controls.OfType<TextBox>().Single(c => c.AccessibleName == "Find Columns").Text = "Cipher Suite";
                var list = controls.OfType<CheckedListBox>().Single();
                var index = Enumerable.Range(0, list.Items.Count).Single(i =>
                    list.Items[i]!.ToString()!.StartsWith("Cipher Suite  ["));
                list.SetItemChecked(index, true);
                Save(editor, Path.Combine(output, "save-view.png"));
                controls.OfType<Button>().Single(c => c.Text == "&Save View").PerformClick();
            }
            catch (Exception error)
            {
                failure = error;
                editor.Close();
            }
        });
        ViewCommand(service.HeaderCell.ContextMenuStrip!, "Save View As…").PerformClick();
        if (failure is not null)
            throw failure;
        ViewCommand(menu, "Default").PerformClick();
        Require(!service.Visible && grid.Columns["Time"]!.Visible, "The default view was not restored.");
        ViewCommand(menu, "My Columns").PerformClick();
        Require(!grid.Columns["Time"]!.Visible && grid.Columns["NegotiationTruncated"]!.Visible,
            "A preset replaced the user's personal columns.");
        ViewCommand(menu, name).PerformClick();
        Require(service.Visible && service.DisplayIndex == 0 && Math.Abs(service.Width - 420) <= 1 &&
            grid.Columns["Cipher"]!.Visible && ViewCommand(menu, name).Checked,
            "Switching views lost the custom column order, width, or checked fields.");

        // Recreate the window from disk, independently of the in-memory column objects.
        var loaded = ViewerSettings.Load(settings.PersistencePath);
        Require(loaded.Warning is null && loaded.ColumnViewSets[grid.Name].Selected == name,
            "The saved view did not round-trip through the viewer configuration.");
        using var reopened = new MainForm(null, loaded);
        var restored = Descendants(reopened).OfType<DataGridView>().Single(item => item.Name == grid.Name);
        Require(restored.Columns["ClientServiceName"]!.DisplayIndex == 0 && restored.Columns["Cipher"]!.Visible &&
            Math.Abs(restored.Columns["ClientServiceName"]!.Width - 420) <= 1,
            "The restarted viewer did not restore the selected custom view.");
    }

    private static DialogResult ShowTestDialog(Form dialog, Control owner)
    {
        // Service desktops cannot enter WinForms' modal loop. Drive the same controls until the test dismisses them.
        dialog.ShowOwned(owner.FindForm() ?? throw new InvalidOperationException("Missing dialog owner."));
        var timer = Stopwatch.StartNew();
        while (dialog.Visible && dialog.DialogResult == DialogResult.None)
        {
            if (timer.Elapsed > TimeSpan.FromSeconds(15))
                throw new TimeoutException($"The test did not close {dialog.Text}.");
            Application.DoEvents();
            Thread.Sleep(10);
        }
        return dialog.DialogResult;
    }

    internal static void ShowOwned(this Form window, Form owner)
    {
        // Assign ownership separately so modeless test windows also work on noninteractive desktops.
        window.Owner = owner;
        window.Visible = true;
    }

    internal static bool RunOwnedWindow(Form runner, Form window)
    {
        // A startup error must end the message loop even if the window never raises Shown.
        var started = false;
        runner.Shown += (_, _) =>
        {
            try
            {
                window.ShowOwned(runner);
                started = true;
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error);
                runner.Close();
            }
        };
        Application.Run(runner);
        return started;
    }

    internal static IEnumerable<Control> Descendants(Control control)
    {
        foreach (Control child in control.Controls)
        {
            yield return child;
            foreach (var descendant in Descendants(child))
                yield return descendant;
        }
    }

    internal static async Task Until(Func<bool> condition, TimeSpan timeout, Func<string>? detail = null)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed > timeout)
                throw new TimeoutException("The UI did not reflect the committed change. " + (detail?.Invoke() ?? ""));
            await Task.Delay(10);
        }
    }

    internal static Task Until(Func<bool> condition, Func<string>? detail = null) =>
        Until(condition, TimeSpan.FromSeconds(30), detail);

    internal static Task Until(Func<bool> condition, int milliseconds) =>
        Until(condition, TimeSpan.FromMilliseconds(milliseconds));

    internal static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private static void Save(Form form, string path)
    {
        form.PerformLayout();

        // Verify command and input bounds while allowing intentional horizontal scrolling in result tables.
        foreach (var control in Descendants(form).Where(control => control.Visible &&
            control is Button or TextBox or ComboBox or CheckBox or NumericUpDown))
        {
            var bounds = form.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
            Require(form.ClientRectangle.Contains(bounds), $"The {control.GetType().Name} is clipped by the window.");
            Require(control.Parent!.ClientRectangle.Contains(control.Bounds),
                $"The {control.GetType().Name} is clipped by its container.");
        }
        using var bitmap = new Bitmap(form.Width, form.Height);
        form.DrawToBitmap(bitmap, new Rectangle(0, 0, bitmap.Width, bitmap.Height));
        bitmap.Save(path, System.Drawing.Imaging.ImageFormat.Png);
    }

    private static void Insert(string path, int index, string livePrefix)
    {
        using var connection = new SqliteConnection($"Data Source={path}");
        connection.Open();
        var columns = new List<string>();
        using (var schema = connection.CreateCommand())
        {
            schema.CommandText = "PRAGMA table_info(connections)";
            using var reader = schema.ExecuteReader();
            while (reader.Read())
                if (reader.GetString(1) != "id")
                    columns.Add(reader.GetString(1));
        }
        using var command = connection.CreateCommand();
        command.CommandText = "BEGIN IMMEDIATE; " +
            "UPDATE metadata SET revision=revision+1,observation_revision=revision+1;" +
            $"INSERT INTO connections({string.Join(',', columns)}) SELECT " +
            string.Join(',', columns.Select(column => column switch
            {
                "flow_id" => "@flow",
                "sni" => "@sni",
                "first_us" or "last_us" => "@time",
                "change_revision" => "(SELECT revision FROM metadata)",
                _ => column
            })) + " FROM connections ORDER BY id LIMIT 1; COMMIT;";
        command.Parameters.AddWithValue("@flow", 1000000000 + index);
        command.Parameters.AddWithValue("@sni", $"{livePrefix}{index}.test");
        command.Parameters.AddWithValue("@time", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000);
        command.ExecuteNonQuery();
    }
}
