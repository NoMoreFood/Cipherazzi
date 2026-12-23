using static Cipherazzi.UiTests.Program;
using System.Diagnostics;
using System.Text.Json;
using Cipherazzi.Data;
using Cipherazzi.Viewer;
using Microsoft.Data.Sqlite;

namespace Cipherazzi.UiTests;

internal static class MigrationUi
{
    public static int Run(string[] args, bool performance)
    {
        var output = Path.GetFullPath(args[1]);
        Directory.CreateDirectory(output);
        var remote = args[0] is "sqlserver" or "postgresql" ?
            DatabaseSource.FromEnvironment(args[0], "CIPHERAZZI_CONNECTION") : null;
        var path = remote is null ? Path.GetFullPath(args[0]) : "";
        if (!performance)
        {
            path = Path.Combine(output, "ui.db");
            using var source = (SqliteConnection)DatabaseSource.Sqlite(args[0]).CreateConnection();
            using var destination = new SqliteConnection($"Data Source={path}");
            source.Open();
            destination.Open();
            source.BackupDatabase(destination);
        }
        var settings = new ViewerSettings
        {
            Theme = "Dark",
            AnalyticsMinutes = 0,
            AnalyticsRefreshSeconds = 2,
            Live = false,
            PersistencePath = Path.Combine(output, "Viewer.config")
        };
        var checks = new List<string>();
        var measurements = new Dictionary<string, double>();
        var errors = new List<string>();
        Application.ThreadException += (_, e) => errors.Add(e.Exception.ToString());
        var startup = Stopwatch.StartNew();
        using var runner = new Form
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000)
        };
        using var window = new MainForm(remote ?? DatabaseSource.Sqlite(path), settings)
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000),
            ClientSize = new Size(1440, 900)
        };
        var exit = 0;
        using var stopProbe = new CancellationTokenSource();
        var probeTask = Task.CompletedTask;
        var screenshotLock = new object();
        var screenshotTicks = 0L;
        var probes = 0;
        var maximumGap = 0.0;
        var stage = "readiness";
        window.Shown += async (_, _) =>
        {
            try
            {
                void Check(bool accepted, string text)
                {
                    if (!accepted) throw new InvalidOperationException(text);
                    checks.Add(text);
                }
                void Save(string name)
                {
                    // Keep test-only bitmap rendering out of the application responsiveness measurement.
                    lock (screenshotLock)
                    {
                        var started = Stopwatch.GetTimestamp();
                        using (var bitmap = new Bitmap(window.Width, window.Height))
                        {
                            window.DrawToBitmap(bitmap, new Rectangle(Point.Empty, window.Size));
                            bitmap.Save(Path.Combine(output, name));
                        }
                        var captured = Stopwatch.GetTimestamp() - started;
                        screenshotTicks += captured;
                        measurements["screenshot_capture_ms"] =
                            measurements.GetValueOrDefault("screenshot_capture_ms") +
                            1000.0 * captured / Stopwatch.Frequency;
                    }
                }
                var controls = Descendants(window);
                var tabs = controls.OfType<TabControl>().Single(control => control.AccessibleName == "Workspace Views");
                var refresh = controls.OfType<Button>().Single(control => control.Text == "&Refresh");
                var connections = controls.OfType<DataGridView>().Single(control => control.Name == "ConnectionsGrid");
                await Until(() => connections.RowCount > 0 && refresh.Enabled);
                measurements["startup_ms"] = startup.Elapsed.TotalMilliseconds;

                // Probe actual UI dispatch without relying on idle-priority window timer messages.
                probeTask = Task.Run(async () =>
                {
                    while (!stopProbe.IsCancellationRequested)
                    {
                        var dispatched = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        lock (screenshotLock)
                        {
                            var started = Stopwatch.GetTimestamp();
                            var excluded = screenshotTicks;
                            var dispatchedStage = stage;
                            window.BeginInvoke(() =>
                            {
                                var elapsed = Stopwatch.GetTimestamp() - started - (screenshotTicks - excluded);
                                var gap = 1000.0 * elapsed / Stopwatch.Frequency;
                                maximumGap = Math.Max(maximumGap, gap);
                                var key = "maximum_ui_gap_" + dispatchedStage + "_ms";
                                measurements[key] = Math.Max(measurements.GetValueOrDefault(key), gap);
                                ++probes;
                                dispatched.SetResult();
                            });
                        }
                        await dispatched.Task;
                        await Task.Delay(20);
                    }
                });

                // Exercise each investigation through its actual tab, loading, and selection workflow.
                var watch = Stopwatch.StartNew();
                stage = "readiness";
                tabs.SelectedIndex = 4;
                measurements["readiness_tab_selection_ms"] = watch.Elapsed.TotalMilliseconds;
                var readiness = controls.OfType<ReadinessView>().Single();
                await Until(() => readiness.Snapshot is not null, () => string.Join(" | ",
                    Descendants(readiness).OfType<Label>().Select(label => label.Text)));
                measurements["readiness_ms"] = watch.Elapsed.TotalMilliseconds;
                var initial = readiness.Snapshot!;
                Check(initial.Total > 0 && initial.Rows.All(row => row.Counts.Values.All(count => count <= row.Total)),
                    "Readiness includes all observations with valid denominators");
                Save("readiness.png");
                if (!performance)
                {
                    // Switch between cohorts that share a property in a normally collapsed category.
                    var cohorts = controls.OfType<DataGridView>().Single(control => control.Name == "ReadinessGrid");
                    var evidence = Descendants(readiness).OfType<PropertyInspector>().Single().Grid;
                    void SelectCohort(string peer) => cohorts.CurrentCell = cohorts.Rows.Cast<DataGridViewRow>()
                        .Single(row => row.Tag is ReadinessRow cohort && cohort.Peer == peer).Cells["Peer"];
                    GridItem Category(string name)
                    {
                        var root = evidence.SelectedGridItem!;
                        while (root.Parent is { } parent)
                            root = parent;
                        return root.GridItems[name]!;
                    }
                    void SelectCompletion()
                    {
                        var category = Category("Completion");
                        category.Expanded = true;
                        evidence.SelectedGridItem = category.GridItems["Completed"]!;
                    }
                    SelectCohort("case-2.migration.test:443");
                    SelectCompletion();
                    SelectCohort("case-1.migration.test:443");
                    Check(evidence.SelectedGridItem == Category("Completion") && !Category("Completion").Expanded &&
                        Category("Cohort").GridItems["Server"]?.Value is "case-1.migration.test:443",
                        "Changing cohorts selects the collapsed header and displays the new server");
                    SelectCompletion();

                    await readiness.SaveBaselineAsync(Path.Combine(output, "baseline.json"));
                    await readiness.ImportBaselineAsync(Path.Combine(output, "baseline.json"));
                    Check(controls.OfType<DataGridView>().Single(control =>
                        control.Name == "BaselineGrid").RowCount == 0,
                        "Baseline save and import preserve evidence without reporting changes");
                    var live = controls.OfType<CheckBox>().Single(control => control.Text == "&Live");
                    live.Checked = true;
                    await Until(() => !ReferenceEquals(initial, readiness.Snapshot));
                    var idle = readiness.Snapshot!.Rows;
                    await Task.Delay(2800);
                    Check(ReferenceEquals(idle, readiness.Snapshot!.Rows),
                        "An unchanged journal does not repeat readiness scans");

                    // Keep fixture writes off the UI thread while measuring application responsiveness.
                    await Task.Run(() =>
                    {
                        using var writer = new SqliteConnection($"Data Source={path}");
                        writer.Open();
                        using var command = writer.CreateCommand();
                        command.CommandText = """
                            BEGIN IMMEDIATE;
                            UPDATE metadata SET revision=revision+1,observation_revision=observation_revision+1;
                            UPDATE connections SET crypto_json=json_set(crypto_json,'$.group_class','Classical',
                                '$.selected_group_id',29,'$.group_standardization','Assigned'),group_name='X25519',
                                change_revision=(SELECT revision FROM metadata) WHERE sni='case-1.migration.test';
                            """ + DatabaseSource.RebuildEvidenceColumns + "COMMIT;";
                        watch.Restart();
                        command.ExecuteNonQuery();
                    });
                    await Until(() => readiness.Snapshot?
                        .Rows.SingleOrDefault(row => row.Peer == "case-1.migration.test:443")
                        ?.ClassicalKeys > 0);
                    measurements["readiness_live_latency_ms"] = watch.Elapsed.TotalMilliseconds;
                    Check(Category("Completion").Expanded && evidence.SelectedGridItem ==
                        Category("Completion").GridItems["Completed"] &&
                        Category("Key Establishment").GridItems["Classical"] is not null,
                        "Refreshing the same cohort updates its evidence and keeps the selected property visible");
                    Check(controls.OfType<DataGridView>().Single(control => control.Name == "BaselineGrid").Rows
                        .Cast<DataGridViewRow>().Any(row => row.Cells["Change"].Value?
                            .ToString()?.Contains("Classical") == true),
                        "Live evidence updates produce an observed baseline regression");
                    live.Checked = false;
                }
                watch.Restart();
                stage = "certificates";
                tabs.SelectedIndex = 5;
                measurements["certificates_tab_selection_ms"] = watch.Elapsed.TotalMilliseconds;
                var inventory = controls.OfType<DataGridView>().Single(control => control.Name == "CertificatesGrid");
                var uses = controls.OfType<DataGridView>().Single(control => control.Name == "CertificateUsesGrid");
                await Until(() => inventory.RowCount > 0);
                var linked = inventory.Rows.Cast<DataGridViewRow>().First(row =>
                    Convert.ToInt64(row.Cells["Observations"].Value) > 0);
                inventory.CurrentCell = linked.Cells[0];
                await Until(() => uses.RowCount > 0);
                measurements["certificate_inventory_and_usage_ms"] = watch.Elapsed.TotalMilliseconds;
                Check(uses.Rows.Cast<DataGridViewRow>().All(row => row.Tag is CertificateUse use &&
                    (use.ChainIndex < 0 ? row.Cells["Position"].Value is null :
                        Convert.ToInt64(row.Cells["Position"].Value) == use.ChainIndex + 1)),
                    "Certificate usage preserves reported chain positions and leaves unknown positions empty");
                Save("certificates.png");
                watch.Restart();
                stage = "policies";
                tabs.SelectedIndex = 6;
                measurements["policies_tab_selection_ms"] = watch.Elapsed.TotalMilliseconds;
                var policyGrid = controls.OfType<DataGridView>().Single(control => control.Name == "PolicyGrid");
                await Until(() => policyGrid.RowCount > 0);
                measurements["policies_ms"] = watch.Elapsed.TotalMilliseconds;
                if (!performance)
                {
                    var editor = controls.OfType<PropertyGrid>().Single(control =>
                        control.AccessibleName == "Cryptographic Policy Editor");
                    var candidate = ((PoliciesView.PolicyEditor)editor.SelectedObject!).Policy;
                    candidate.Name = "Scoped UI policy";
                    candidate.ServerName = "case-1.migration.test";
                    candidate.RequirePostQuantumServerAuthentication = true;
                    controls.OfType<Button>().Single(control => control.Text == "Appl&y Policies").PerformClick();
                    await Until(() => policyGrid.RowCount > 0 &&
                        policyGrid.Rows[0].Cells["Policy"].Value?.ToString() == "Scoped UI policy");
                    Check(Convert.ToInt64(policyGrid.Rows[0].Cells["Applicable"].Value) == 100 &&
                        Convert.ToInt64(policyGrid.Rows[0].Cells["Violations"].Value) == 100,
                        "Edited scoped policies persist and evaluate the intended observations");
                    Check(ViewerSettings.Load(settings.PersistencePath)
                        .ScopedPolicies.Single().Name == "Scoped UI policy",
                        "Applied policy configuration reloads correctly");
                }
                Save("policies.png");
                if (!performance)
                {
                    // All example peers have repeated observations in the fixture.
                    var examples = controls.OfType<DataGridView>().Single(table => table.Name == "PolicyExamplesGrid");
                    await Until(() => examples.RowCount > 0);
                    var example = (PolicyExample)examples.Rows[0].Tag!;
                    var click = typeof(DataGridView).GetMethod("OnCellDoubleClick",
                        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
                    click.Invoke(examples, [new DataGridViewCellEventArgs(0, 0)]);
                    await Until(() => tabs.SelectedIndex == 0 && connections.RowCount == 1 && refresh.Enabled);
                    var rows = (List<ConnectionRow>)typeof(MainForm).GetField("rows",
                        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(window)!;
                    Check(rows.Single().Id == example.Id,
                        "Policy example opens exactly one matching flow on a shared peer");
                }
                Check(errors.Count == 0, "Investigation workflows raise no UI thread exceptions");
                stopProbe.Cancel();
                await probeTask;
                Check(probes > 0, "Responsiveness probe reached the UI thread");
                Check(maximumGap < 1500, "Investigation views remain responsive while database work runs");

                // Closing immediately after starting a large read exercises cancellation and task draining.
                tabs.SelectedIndex = 4;
                refresh.PerformClick();
                await Task.Delay(30);
                watch.Restart();
                window.Close();
                await Until(() => window.IsDisposed, 10000);
                measurements["close_during_read_ms"] = watch.Elapsed.TotalMilliseconds;
            }
            catch (Exception error)
            {
                exit = 1;
                errors.Add(error.ToString());
                stopProbe.Cancel();
                await probeTask;
                window.Close();
                await Until(() => window.IsDisposed, 10000);
            }
            finally
            {
                measurements["maximum_ui_gap_ms"] = maximumGap;
                File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(new
                {
                    mode = performance ? "performance" : "functional",
                    checks,
                    measurements,
                    errors
                }, new JsonSerializerOptions { WriteIndented = true }));
                runner.Close();
            }
        };
        return RunOwnedWindow(runner, window) ? exit : 1;
    }

}
