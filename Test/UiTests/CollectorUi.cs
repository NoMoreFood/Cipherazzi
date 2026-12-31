using static Cipherazzi.UiTests.Program;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Cipherazzi.Data;
using Cipherazzi.Viewer;
using Microsoft.Data.Sqlite;

namespace Cipherazzi.UiTests;

// Exercise real collector launches and service discovery without changing the machine's installed services.
internal static class CollectorUi
{
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetKernelObjectSecurity(Microsoft.Win32.SafeHandles.SafeWaitHandle handle,
        uint information, byte[] descriptor);

    public static int Run(string[] args)
    {
        var collector = Path.GetFullPath(args[0]);
        var fixtures = Path.GetFullPath(args[1]);
        var output = Path.GetFullPath(args[2]);
        Directory.CreateDirectory(output);
        var checks = new List<string>();
        var exit = 0;
        string replay;
        try
        {
            CheckArguments(output, checks);
            replay = CheckLaunch(collector, fixtures, output, checks);
        }
        catch (Exception error)
        {
            File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(new
            { result = "failed", checks, error = error.ToString() },
                new JsonSerializerOptions { WriteIndented = true }));
            return 1;
        }
        var settings = new ViewerSettings { Theme = "Light", PersistencePath = Path.Combine(output, "Viewer.config") };
        UiTheme.Select(settings.Theme);
        var status = new CollectorStatus(CollectorState.Absent);
        CollectorStatus.Probe = () => Volatile.Read(ref status);
        CollectorStatus.StartService = () => throw new System.ComponentModel.Win32Exception(1223);
        using var window = new MainForm(null, settings)
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000)
        };
        window.Shown += async (_, _) =>
        {
            try
            {
                await CheckDialog(collector, fixtures, output, checks);

                // A standalone collector also keeps the viewer from offering another launch.
                var buttons = Descendants(window).OfType<Button>().ToList();
                var launch = buttons.Single(control => control.Text == "La&unch Collector…");
                var service = buttons.Single(control => control.AccessibleName == "Start the Cipherazzi Service");
                await Until(() => launch.Visible && launch.Enabled && !service.Visible);
                var primary = buttons.Single(control => control.Visible && control.Text == "Launch Collector…");
                status = new(CollectorState.Standalone);
                await Until(() => !launch.Visible && !service.Visible);
                checks.Add("Only Launch Collector is offered without a service, and hidden during standalone capture");

                // The service command line can override the journal in the configuration file.
                const string image = @"C:\Program Files\Cipherazzi\Cipherazzi.Collector.exe";
                var config = Path.Combine(output, "Collector Settings.json");
                File.WriteAllText(config, JsonSerializer.Serialize(new { db = Path.GetRelativePath(output, replay) }));
                var command = $"\"{image}\" --service --config \"{config}\"";
                var journal = Path.GetFullPath(args[3]);
                status = new(CollectorState.Stopped);
                await Until(() => launch.Visible && service.Visible && service.Enabled);
                service.PerformClick();
                await Until(() => launch.Visible && service.Visible &&
                    Descendants(window).OfType<Label>().Any(label => label.Text == "Service start cancelled."));
                checks.Add("Declining elevation restores both startup choices");

                CollectorStatus.StartService = () => Volatile.Write(ref status, new(CollectorState.Starting));
                Require(primary.Visible && primary.Text == "Start Service", "Missing service action in the workspace.");
                primary.PerformClick();
                await Until(() => Volatile.Read(ref status).State == CollectorState.Starting &&
                    (!service.Visible || !service.Enabled) && (!launch.Visible || !launch.Enabled));
                status = new(CollectorState.Running, $"{command} --db \"{journal}\"");
                await CheckConnected(window, journal);
                Require(!service.Visible && !launch.Visible, "A running service still offers startup actions.");
                checks.Add("Starting a stopped service follows its command-line journal once running");

                // A running service supplies a default source only when none was explicitly requested.
                status = new(CollectorState.Running, command);
                foreach (var initial in new[] { null, DatabaseSource.Sqlite(journal) })
                {
                    using var opened = new MainForm(initial, settings)
                    {
                        ShowInTaskbar = false,
                        StartPosition = FormStartPosition.Manual,
                        Location = new Point(-20000, -20000)
                    };
                    opened.ShowOwned(window);
                    await CheckConnected(opened, initial?.FilePath ?? replay);
                    if (initial is not null)
                    {
                        // Wait through a service transition to catch late replacement of the explicit source.
                        status = new(CollectorState.Stopped);
                        await Until(() => Descendants(opened).OfType<Button>().Any(button =>
                            button.AccessibleName == service.AccessibleName && button.Visible));
                        Require(CaptureHealthText(opened).StartsWith(
                            $"Database: {initial.FilePath}{Environment.NewLine}", StringComparison.Ordinal),
                            "Service discovery replaced the database chosen at startup.");
                    }
                    opened.Close();
                    await Until(() => opened.IsDisposed);
                }
                checks.Add("Startup follows the service's relative journal and respects an explicit database");

                // Measure the connected toolbar with both startup actions visible.
                await Until(() => launch.Visible && service.Visible);
                foreach (var (points, size) in new[] { (9f, new Size(1440, 900)), (12f, new Size(1100, 750)),
                    (16f, new Size(1000, 750)) })
                {
                    window.Font = new Font("Segoe UI", points);
                    window.ClientSize = size;
                    await Task.Delay(200);
                    CheckToolbar(window);
                    using var bitmap = new Bitmap(window.Width, window.Height);
                    window.DrawToBitmap(bitmap, window.ClientRectangle);
                    bitmap.Save(Path.Combine(output, $"toolbar-{points}.png"));
                }
                checks.Add("Toolbar commands fit without overlap at compact widths and larger text sizes");
                await CheckSpyControls(window, replay, output);
                checks.Add("Live spy controls track the selected journal, PID, capture mode and collector state");
                File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(new
                { result = "passed", checks }, new JsonSerializerOptions { WriteIndented = true }));
            }
            catch (Exception error)
            {
                exit = 1;
                File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(new
                { result = "failed", checks, error = error.ToString() },
                    new JsonSerializerOptions { WriteIndented = true }));
            }
            finally { window.Close(); }
        };
        Application.Run(window);
        return exit;
    }

    private static async Task CheckSpyControls(MainForm window, string journal, string output)
    {
        // Simulate a collector in this process so the real pipe client and controls run without elevation.
        var run = $"{DatabaseSource.UtcNowUs}-{Environment.ProcessId}-{Random.Shared.Next()}";
        using (var connection = new SqliteConnection($"Data Source={journal}"))
        {
            connection.Open();
            using var insert = connection.CreateCommand();
            insert.CommandText = """
                INSERT INTO capture_sessions(id,started_us,updated_us,source,process_status,status,computer_name)
                VALUES(@id,@now,@now,'fixture','disabled','running','local');
                INSERT INTO endpoint_events(id,run_id,timestamp_us,provider,kind,result,pid,peer,port,
                    protocol,cipher,certificate_id,detail_json,change_revision)
                VALUES('ldap-event',@id,@now,'Microsoft-Windows-LDAP-Client','Search Request','Redacted',4242,
                    '',0,'LDAP','','',
                    '{"ldap_process":"directory.exe","search_base":"DC=example","requested_attributes":"givenName"}',1)
                """;
            insert.Parameters.AddWithValue("@id", run);
            insert.Parameters.AddWithValue("@now", DatabaseSource.UtcNowUs);
            insert.ExecuteNonQuery();
        }
        var copy = Path.Combine(output, "copy.db");
        using (var source = new SqliteConnection($"Data Source={journal}"))
        using (var target = new SqliteConnection($"Data Source={copy}"))
        {
            source.Open();
            target.Open();
            source.BackupDatabase(target);
        }

        // General endpoint filters and the LDAP workspace must find the same process and search metadata.
        var database = DatabaseSource.Sqlite(journal);
        var filter = new Query("", "", false, PageCursor.Newest)
        {
            Conditions = [new(ObservationField.Process, FilterComparison.Equals, "directory.exe")]
        };
        foreach (var term in new[] { "directory.exe", "DC=example", "givenName" })
            Require(Insights.ReadEvents(database, filter with { Search = term }, long.MaxValue, "\uffff",
                0, default).Rows.Single().Process == "directory.exe", "Missing LDAP endpoint match for " + term);

        using var fixture = new SqliteConnection($"Data Source={journal}");
        fixture.Open();
        using var heartbeat = fixture.CreateCommand();
        heartbeat.CommandText = "UPDATE capture_sessions SET updated_us=@updated WHERE id=@id";
        heartbeat.Parameters.AddWithValue("@id", run);
        var updated = heartbeat.Parameters.AddWithValue("@updated", DatabaseSource.UtcNowUs);
        using var server = new NamedPipeServerStream("Cipherazzi.Spy." + run, PipeDirection.InOut, 1,
            PipeTransmissionMode.Message, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var current = new SpyStatus(journal, 0, true, false, true, false, false, 0, true, null);
        async Task Respond()
        {
            var bytes = new byte[512];
            while (!stop.IsCancellationRequested)
            {
                await server.WaitForConnectionAsync(stop.Token);
                var length = await server.ReadAsync(bytes, stop.Token);
                updated.Value = DatabaseSource.UtcNowUs;
                heartbeat.ExecuteNonQuery();
                using var request = JsonDocument.Parse(bytes.AsMemory(0, length));
                var command = request.RootElement;
                var action = command.GetProperty("Action").GetString();
                if (action != "Status")
                {
                    Require(command.GetProperty("Revision").GetUInt64() == current.Revision, "Stale spy action.");
                    current = action switch
                    {
                        "DisableHttp" => current with { Http = false },
                        "EnableLdap" => current with { LdapPid = command.GetProperty("Pid").GetUInt32() },
                        "DisableLdap" => current with { LdapPid = 0 },
                        _ => throw new InvalidOperationException("Unexpected spy action.")
                    };
                    current = current with { Revision = current.Revision + 1 };
                }
                await server.WriteAsync(JsonSerializer.SerializeToUtf8Bytes(current), stop.Token);
                Require(await server.ReadAsync(bytes, stop.Token) == 0, "A spy control connection was reused.");
                server.Disconnect();
            }
        }
        var responding = Respond();
        try
        {
            var controls = Descendants(window).ToList();
            var tabs = controls.OfType<WorkspaceTabs>().Single();
            var toggle = controls.OfType<Button>().Single(item => item.Name == "SpyToggle");
            var summary = controls.OfType<Label>().Single(item => item.AccessibleName == "Live Spy Status");
            var pid = controls.OfType<NumericUpDown>().Single(item => item.AccessibleName == "LDAP Spy PID");
            await window.ConnectAsync(DatabaseSource.Sqlite(journal));
            tabs.SelectedTab = tabs.TabPages.Cast<TabPage>().Single(item => item.Text == "HTTP Spy");
            await Until(() => toggle.Visible && summary.Text == "Service · Proxy · On");
            Require(!pid.Visible, "HTTP Spy exposed the LDAP process field.");
            toggle.PerformClick();
            await Until(() => toggle.Visible && !current.Http && summary.Text.EndsWith("Off"));
            Require(Control.IsMnemonic('A', toggle.Text), "Enable HTTP Spy conflicts with Export HAR or paging.");
            current = current with { ProxyAvailable = false };
            await Until(() => !toggle.Visible && summary.Text.Contains("CipherazziLoopback"));

            // A second Viewer or the target process exiting can change state without refreshing the journal.
            current = current with { Service = false };
            tabs.SelectedTab = tabs.TabPages.Cast<TabPage>().Single(item => item.Text == "LDAP Spy");
            await Until(() => pid.Visible && !toggle.Enabled);
            pid.Text = "4242";
            Require(toggle.Enabled, "Typing a PID did not enable LDAP Spy.");
            var search = controls.OfType<TextBox>().Single(item => item.PlaceholderText.Length > 0);
            var label = controls.OfType<Label>().Single(item => item.Text == "&PID");
            Require(search.Width >= 4 * search.Font.Height && label.Right <= pid.Left && pid.Right <= toggle.Left,
                "Spy controls displaced Search or reordered the PID input.");
            foreach (var item in new Control[] { search, label, pid, toggle })
                Require(item.Parent!.ClientRectangle.Contains(item.Bounds) && window.ClientRectangle.Contains(
                    window.RectangleToClient(item.RectangleToScreen(item.ClientRectangle))), "Clipped spy command.");
            using var bitmap = new Bitmap(window.Width, window.Height);
            window.DrawToBitmap(bitmap, window.ClientRectangle);
            bitmap.Save(Path.Combine(output, "spy-controls.png"));
            toggle.PerformClick();
            await Until(() => toggle.Visible && !pid.Visible && summary.Text == "Standalone · PID 4242");
            toggle.PerformClick();
            await Until(() => pid.Visible && current.LdapPid == 0);
            Require(pid.Text == "0" && !toggle.Enabled, "LDAP Spy kept a typed PID after disabling tracing.");
            current = current with { LdapPid = 1234, Revision = current.Revision + 1 };
            await Until(() => !pid.Visible && summary.Text.EndsWith("PID 1234"));
            current = current with { LdapPid = 0, Revision = current.Revision + 1 };
            await Until(() => pid.Visible);

            // Clear the LDAP search with two independent filters already set on the other tabs.
            window.ApplyFilters(new Query("", "TLS 1.2", true, PageCursor.Newest), InvestigationTarget.Connections);
            window.ApplyFilters(filter, InvestigationTarget.Endpoints);
            search.Text = "absent-from-LDAP";
            var ldap = Descendants(window).OfType<DataGridView>().Single(item => item.Name == "LdapSpyGrid");
            await Until(() => Descendants(ldap).OfType<Button>().Any(b => b.Visible && b.Text == "Clear Search"));
            Descendants(ldap).OfType<Button>().Single(b => b.Visible && b.Text == "Clear Search").PerformClick();
            await Until(() => search.Text.Length == 0 && ldap.Rows.Count == 1);
            Require(Descendants(tabs.SelectedTab!).OfType<Label>().Any(item => item.Visible &&
                item.Text == "1 Event · Page 1 · Windows LDAP Client Trace"),
                "Clearing the search did not restore the LDAP trace summary.");
            pid.Text = "1234";
            tabs.SelectedTab = tabs.TabPages.Cast<TabPage>().Single(item => item.Text == "Endpoint Telemetry");
            Require(controls.OfType<Button>().Any(b => b.Visible && b.Text == "&Filters… *") &&
                controls.OfType<ComboBox>().Single(c => c.AccessibleName == "Observed Protocol").Text == "TLS 1.2" &&
                controls.OfType<CheckBox>().Single(c => c.Text == "Partial E&xchanges").Checked,
                "Clearing LDAP search discarded endpoint or connection filters.");
            tabs.SelectedTab = tabs.TabPages.Cast<TabPage>().Single(item => item.Text == "LDAP Spy");
            await Until(() => pid.Visible && !toggle.Enabled && pid.Text == "0");
            await window.ConnectAsync(DatabaseSource.Sqlite(copy));
            Require(!toggle.Visible && await SpyStatus.RequestAsync(DatabaseSource.Sqlite(copy), stop.Token) is null,
                "A copied journal controlled the original capture.");

            // Keep the server reachable to prove that stale and superseded runs are ignored before connecting.
            updated.Value = DatabaseSource.UtcNowUs - 2 * Database.HeartbeatStaleMilliseconds *
                DatabaseSource.MicrosecondsPerMillisecond;
            heartbeat.ExecuteNonQuery();
            Require(await SpyStatus.RequestAsync(database, stop.Token) is null, "A stale heartbeat appeared live.");
            updated.Value = DatabaseSource.UtcNowUs;
            heartbeat.ExecuteNonQuery();
            using var stopped = fixture.CreateCommand();
            stopped.CommandText = """
                INSERT INTO capture_sessions(id,started_us,updated_us,stopped_us,source,
                    process_status,status,computer_name)
                VALUES('newer',@now,@now,@now,'fixture','disabled','stopped','local')
                """;
            stopped.Parameters.AddWithValue("@now", DatabaseSource.UtcNowUs);
            stopped.ExecuteNonQuery();
            Require(await SpyStatus.RequestAsync(database, stop.Token) is null, "A prior run hid the stopped session.");
        }
        finally
        {
            stop.Cancel();
            try { await responding; }
            catch (OperationCanceledException) { }
        }
    }

    private static string CaptureHealthText(Form window)
    {
        var text = "";
        var show = UiLayout.ShowDialog;
        try
        {
            UiLayout.ShowDialog = (dialog, _) =>
            {
                text = Descendants(dialog).OfType<TextBox>().Single(control =>
                    control.AccessibleName == "Capture Health").Text;
                return DialogResult.Cancel;
            };
            Descendants(window).OfType<Button>().Single(control => control.Text == "Capture &Health").PerformClick();
        }
        finally { UiLayout.ShowDialog = show; }
        return text;
    }

    private static async Task CheckConnected(Form window, string journal)
    {
        var controls = Descendants(window).ToList();
        var grid = controls.OfType<DataGridView>().Single(control => control.Name == "ConnectionsGrid");
        var live = controls.OfType<CheckBox>().Single(control => control.Text == "&Live");
        var health = controls.OfType<Button>().Single(control => control.Text == "Capture &Health");
        await Until(() => grid.RowCount > 0 && health.Visible && health.Enabled,
            () => $"Expected observations from {journal}.");
        Require(!controls.OfType<Label>().Any(label => label.Text == journal),
            "The database path should not be displayed on the main toolbar.");
        Require(CaptureHealthText(window).StartsWith($"Database: {journal}{Environment.NewLine}",
            StringComparison.Ordinal), $"Capture Health did not report {journal}.");
        Require(live.Visible && live.Checked, "The viewer did not start monitoring the journal.");
    }

    internal static void CheckToolbar(Form window)
    {
        var toolbar = Descendants(window).OfType<FlowLayoutPanel>().Single(control =>
            control.AccessibleName == "Main Commands");
        var controls = toolbar.Controls.Cast<Control>().Where(control => control.Visible).ToArray();
        foreach (var control in controls)
        {
            Require(toolbar.ClientRectangle.Contains(control.Bounds) && window.ClientRectangle.Contains(
                window.RectangleToClient(control.RectangleToScreen(control.ClientRectangle))),
                $"Toolbar control '{control.Text}' is clipped.");
            Require(controls.Where(other => other != control).All(other =>
                !other.Bounds.IntersectsWith(control.Bounds)),
                $"Toolbar control '{control.Text}' overlaps another control.");
            Require(control.Width >= control.GetPreferredSize(Size.Empty).Width,
                $"Toolbar control '{control.Text}' is narrower than its text.");
        }
    }

    private static void CheckArguments(string output, List<string> checks)
    {
        var journal = Path.Combine(output, "arguments.db");
        Require(new CollectorOptions { Journal = journal }.Arguments().SequenceEqual(["--db", journal]),
            "Default options should pass only the journal.");
        var tuned = new CollectorOptions
        {
            Journal = journal,
            Traffic = CollectorTraffic.Loopback,
            DurationSeconds = 30,
            Processes = false,
            Http = false,
            ClassifyRaw = true,
            Schannel = true,
            HttpSpy = true,
            Credentials = true,
            BodyKilobytes = 128,
            HttpSpyDays = 1,
            RetentionDays = 0,
            MaxFlows = 1000,
            BufferMegabytes = 64
        };
        Require(tuned.Validate() is null && tuned.Arguments().SequenceEqual(["--db", journal, "--loopback-only",
            "--duration", "30", "--no-process", "--schannel", "--max-flows", "1000", "--buffer-mb", "64",
            "--no-http", "--classify-raw", "--httpspy", "--httpspy-credentials", "--httpspy-body-kb", "128",
            "--httpspy-retention-days", "1", "--retention-days", "0"]), "Changed options map to the wrong arguments.");
        var spaced = Path.Combine(output, "has space", "a.db");
        Require(new CollectorOptions { Journal = spaced }.CommandLine("C:\\Program Files\\c.exe")
            .Equals($"\"C:\\Program Files\\c.exe\" --db \"{spaced}\""), "Paths with spaces were not quoted.");
        var missing = Path.Combine(output, "missing");
        foreach (var (options, expected) in new (CollectorOptions, string)[]
        {
            (new() { Journal = Path.Combine(missing, "deeper", "a.db") }, "parent does not exist"),
            (new() { Journal = Path.Combine(output, "invalid\".db") }, "double quotes"),
            (new() { Journal = journal, Live = false, Replay = Path.Combine(missing, "a.pcap") }, "capture file"),
            (new() { Journal = journal, Live = false }, "capture file"),
            (new() { Journal = journal, KeyLog = journal }, "key log"),
            (new() { Journal = journal, Credentials = true }, "HTTP Spy is on"),
            (new() { Journal = journal, EndpointOnly = true }, "needs Schannel"),
            (new() { Journal = journal, EndpointOnly = true, Schannel = true, HttpSpy = true }, "endpoint-only"),
            (new() { Journal = journal, EndpointOnly = true, Schannel = true, Traffic = CollectorTraffic.Network },
                "live packet capture")
        })
            Require(options.Validate() is { } problem && problem.Contains(expected, StringComparison.OrdinalIgnoreCase),
                $"Invalid options were accepted or misreported: {expected}.");
        checks.Add("Launch options become collector arguments and invalid combinations are rejected");
        var passive = new CollectorOptions { Journal = journal, HttpSpy = true,
            KeyLog = Path.Combine(output, "not-created-yet.log") };
        Require(passive.Validate() is null && passive.Arguments().Contains("--keylog"),
            "Live passive capture rejected a key log that the target will create.");
    }

    private static string CheckLaunch(string collector, string fixtures, string output, List<string> checks)
    {
        // The folder name holds characters that the command interpreter treats specially outside quotes.
        var folder = Path.Combine(output, "run&(1)^100%PATH%");
        Directory.CreateDirectory(folder);
        var capture = Path.Combine(folder, "replay&(1).pcap");
        var keyLog = Path.Combine(folder, "secrets%PATH%.log");
        File.Copy(Path.Combine(fixtures, "httpspy.pcap"), capture, true);
        File.Copy(Path.Combine(fixtures, "secrets.log"), keyLog, true);
        var options = new CollectorOptions
        {
            Journal = Path.Combine(folder, "new folder", "replay%PATH%.db"),
            Live = false,
            Replay = capture,
            KeyLog = keyLog,
            HttpSpy = true
        };
        using (var run = CollectorLauncher.Start(options, collector, visible: false))
        {
            var process = run.Process;
            CollectorLauncher.WaitForCaptureAsync(options, process).GetAwaiter().GetResult();
            Require(process.WaitForExit(120000) && process.ExitCode == 0, "The replay did not finish cleanly.");
        }
        Require(HttpSpyStore.Read(DatabaseSource.Sqlite(options.Journal), "", PageCursor.Newest, 50, null,
            CancellationToken.None)?.Rows.Count > 0, "The replay produced no decoded messages.");
        checks.Add("The collector starts from launch options and decodes a replayed capture");

        // A ready capture launches a real child with a private key-log environment, without changing its parent.
        var probe = Path.Combine(folder, "target-keylog.txt");
        File.Delete(probe);
        var previousProbe = Environment.GetEnvironmentVariable(Program.KeyLogProbe);
        var previousKeyLog = Environment.GetEnvironmentVariable("SSLKEYLOGFILE");
        using (var current = Process.GetCurrentProcess())
        using (var ready = new EventWaitHandle(false, EventResetMode.ManualReset,
            $"Local\\Cipherazzi-Ready-{current.Id}"))
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var access = new RawSecurityDescriptor($"D:P(A;;0x00100000;;;{identity.User!.Value})");
                var descriptor = new byte[access.BinaryLength];
                access.GetBinaryForm(descriptor, 0);
                Require(SetKernelObjectSecurity(ready.SafeWaitHandle, 4, descriptor),
                    "Could not restrict the capture readiness event to waiting only.");
                Environment.SetEnvironmentVariable(Program.KeyLogProbe, probe);
                var launch = CollectorLauncher.WaitForCaptureAsync(options with { Live = true, Replay = "",
                    TargetApp = Environment.ProcessPath! }, current);
                Thread.Sleep(100);
                Require(!File.Exists(probe), "The target application launched before capture was ready.");
                ready.Set();
                launch.GetAwaiter().GetResult();
                Require(SpinWait.SpinUntil(() =>
                {
                    try { return File.ReadAllText(probe) == keyLog; }
                    catch (IOException) { return false; }
                }, 10000),
                    "The target application did not inherit its TLS key log.");
                Require(Environment.GetEnvironmentVariable("SSLKEYLOGFILE") == previousKeyLog,
                    "Launching a target changed the parent process's TLS key log.");
            }
            finally { Environment.SetEnvironmentVariable(Program.KeyLogProbe, previousProbe); }
        }
        checks.Add("Target launch waits for capture readiness and gives only the child its TLS key log");

        // A short replay can fail and close its console before the first readiness poll.
        var damaged = Path.Combine(folder, "damaged.pcap");
        File.WriteAllText(damaged, "this is not a packet capture");
        using (var run = CollectorLauncher.Start(options with { Journal = Path.Combine(folder, "failed.db"),
            Replay = damaged, KeyLog = "", HttpSpy = false }, collector, visible: false))
        {
            Require(run.Process.WaitForExit(60000) && run.Process.ExitCode != 0 &&
                run.Failure().Contains("PCAP"), "The Viewer lost the reason for a failed replay.");
        }
        checks.Add("A failed replay reports the collector's error after the process exits");
        return options.Journal;
    }

    private static async Task CheckDialog(string collector, string fixtures, string output, List<string> checks)
    {
        // Exercise a populated default journal and an explicit selection with the same incompatible schema.
        var original = Path.Combine(output, "capture.db");
        var custom = Path.Combine(output, "custom.db");
        const long previous = DatabaseSource.CollectorSchemaVersion - 1;
        using (var database = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = original, Pooling = false }.ToString()))
        {
            database.Open();
            using var initialize = database.CreateCommand();
            initialize.CommandText = $"""
                PRAGMA journal_mode=WAL;
                PRAGMA application_id={DatabaseSource.CollectorApplicationId};
                PRAGMA user_version={previous};
                CREATE TABLE metadata(legacy TEXT);
                INSERT INTO metadata VALUES('old');
                """;
            initialize.ExecuteNonQuery();
        }
        var contents = File.ReadAllBytes(original);
        File.Copy(original, custom, true);
        using var dialog = new CollectorDialog(original, collector, defaultJournal: original)
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000)
        };
        dialog.Show();
        var controls = Descendants(dialog).ToArray();
        T Find<T>(Func<T, bool> match) where T : Control => controls.OfType<T>().Single(match);
        var mode = Find<ComboBox>(control => control.AccessibleName == "Collector Mode");
        var traffic = Find<ComboBox>(control => control.AccessibleName == "Traffic to Capture");
        var journal = Find<TextBox>(control => control.AccessibleName == "Journal File");
        var capture = Find<TextBox>(control => control.AccessibleName == "Capture File to Replay");
        var keyLog = Find<TextBox>(control => control.AccessibleName == "TLS Key Log");
        var command = Find<TextBox>(control => control.AccessibleName == "Collector Command Line");
        var start = Find<Button>(control => control.Text == "&Start Collector");
        var spy = Find<CheckBox>(control => control.Text == "Decode &Web Traffic (HTTP Spy)");
        var schannel = Find<CheckBox>(control => control.Text == "Collect Schannel E&vents");
        var endpoint = Find<CheckBox>(control => control.Text == "&Endpoint Events Only");
        var ldapPid = Find<NumericUpDown>(control => control.AccessibleName == "LDAP Spy PID");
        var processes = Find<CheckBox>(control => control.Text == "Attribute Connections to &Processes");

        // The preview explains the pending overwrite without changing the journal.
        await Until(() => start.Enabled && command.Text.Contains($"--replace-schema {previous}"));
        Require(journal.Text == original && command.Text.Contains(original) && controls.OfType<Label>().Any(label =>
            label.Visible && label.Text.Contains("overwrite capture.db")), "The overwrite was not explained.");
        using (var bitmap = new Bitmap(dialog.Width, dialog.Height))
        {
            dialog.DrawToBitmap(bitmap, new Rectangle(Point.Empty, dialog.Size));
            bitmap.Save(Path.Combine(output, "journal-choice.png"));
        }
        journal.Text = custom;
        start.PerformClick();
        await Until(() => controls.OfType<Label>().Any(label => label.Visible && label.Text.Contains("schema")));
        Require(dialog.Options == null && journal.Text == custom && !start.Enabled &&
            !command.Text.Contains("--replace-schema") && contents.SequenceEqual(File.ReadAllBytes(custom)),
            "An incompatible custom journal was accepted or modified.");
        checks.Add("Only an incompatible default journal is marked for replacement");

        // A second click at the same screen position must toggle decoding back without intermediate sizes.
        void ToggleDecode(bool enabled)
        {
            spy.Select();
            var location = spy.PointToScreen(Point.Empty);
            var resizes = 0;
            var moves = 0;
            void Resized(object? sender, EventArgs args) => ++resizes;
            void Moved(object? sender, EventArgs args) => ++moves;
            dialog.SizeChanged += Resized;
            command.LocationChanged += Moved;
            spy.Checked = enabled;
            dialog.SizeChanged -= Resized;
            command.LocationChanged -= Moved;
            Require(spy.Focused && spy.PointToScreen(Point.Empty) == location && resizes <= 1 && moves <= 1,
                $"HTTP Spy moved the checkbox or exposed intermediate layouts ({resizes} resizes, {moves} moves).");
            Require(keyLog.Visible == enabled && command.Text.Contains("--httpspy") == enabled,
                "HTTP Spy fields and the command preview did not change together.");
        }

        // Live capture hides the replay files, and choices that cannot combine stay unavailable.
        journal.Text = original;
        await Until(() => start.Enabled);
        Require(!capture.Visible && processes.Visible && command.Text.Contains(original) &&
            !command.Text.Contains("--replay"), "The live capture dialog is not ready to start: " +
            $"start {start.Enabled}, capture {capture.Visible}, processes {processes.Visible}, {command.Text}");
        Require(!endpoint.Enabled, "Endpoint-only collection is offered without Schannel events.");
        traffic.SelectedIndex = 1;
        schannel.Checked = true;
        endpoint.Checked = true;
        Require(!spy.Enabled && command.Text.Contains("--endpoint-only") && !command.Text.Contains("--no-loopback"),
            "Endpoint-only collection can still be combined with packet capture options.");
        schannel.Checked = false;
        Require(!endpoint.Checked && spy.Enabled && command.Text.Contains("--no-loopback"),
            "Leaving endpoint-only collection lost the live capture settings.");
        ldapPid.Text = "4242";
        Require(ldapPid.Visible && endpoint.Enabled && command.Text.Contains("--ldap-spy-pid 4242"),
            "Typing the LDAP PID did not update the preview and enable endpoint-only collection.");
        endpoint.Checked = true;
        Require(!schannel.Checked && !spy.Enabled && command.Text.Contains("--ldap-spy-pid 4242") &&
            command.Text.Contains("--endpoint-only"), "LDAP Spy did not scope its endpoint-only command to the PID.");
        endpoint.Checked = false;
        ToggleDecode(true);
        var liveHint = keyLog.AccessibleDescription;
        keyLog.Text = Path.Combine(output, "new-live-keys.log");
        Require(keyLog.Visible && start.Enabled && command.Text.Contains("--keylog") &&
            Descendants(dialog).OfType<Button>().Any(button => button.Visible &&
                button.Text == "Launch Target App With Key Log…"), "Live key log and target launch are unavailable.");
        ToggleDecode(false);
        keyLog.Clear();

        // Replay asks for the capture and, with HTTP Spy, the key log; a missing file blocks Start with a reason.
        mode.SelectedIndex = 1;
        Require(!ldapPid.Visible && !command.Text.Contains("--ldap-spy-pid"), "Replay still exposes live LDAP Spy.");
        Require(capture.Visible && !keyLog.Visible && !processes.Visible && !start.Enabled,
            "The replay dialog does not ask for a capture file.");
        capture.Text = Path.Combine(output, "missing.pcap");
        Require(!start.Enabled && Descendants(dialog).OfType<Label>().Any(label =>
            label.Visible && label.Text.Contains("capture file")), "A missing capture file was accepted.");
        capture.Text = Path.Combine(fixtures, "httpspy.pcap");
        Require(start.Enabled && !traffic.Visible && !command.Text.Contains("--no-loopback"),
            "A hidden live traffic choice blocked replay or changed its arguments.");
        ToggleDecode(true);
        Require(!string.IsNullOrWhiteSpace(keyLog.AccessibleDescription) && keyLog.AccessibleDescription != liveHint,
            "The key log guidance did not change from live capture to replay.");
        ToggleDecode(false);
        ToggleDecode(true);
        checks.Add("HTTP Spy expands and collapses below the focused checkbox in one resize in live and replay modes");
        keyLog.Text = Path.Combine(fixtures, "secrets.log");
        Require(keyLog.Visible && start.Enabled && command.Text.Contains("--replay") &&
            command.Text.Contains("--keylog") && command.Text.Contains("--httpspy"),
            "The replay options did not reach the command line.");
        start.PerformClick();
        await Until(() => dialog.Options != null);
        Require(dialog.Options is { Live: false, HttpSpy: true, ReplaceSchema: previous } chosen &&
            chosen.KeyLog == Path.Combine(fixtures, "secrets.log"), "Start did not return the chosen options.");
        checks.Add("The launch dialog shows only the choices that apply and explains what blocks Start");

        // Reusing the same launch options must preserve a journal replaced by an earlier launch.
        Require(contents.SequenceEqual(File.ReadAllBytes(original)), "The Viewer modified the journal before launch.");
        for (var count = 1; count <= 2; ++count)
        {
            using var run = CollectorLauncher.Start(dialog.Options!, collector, visible: false);
            await run.Process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
            Require(run.Process.ExitCode == 0, run.Failure());
            Require(CollectorLauncher.JournalVersion(original) == DatabaseSource.CollectorSchemaVersion,
                "The collector failed to replace the incompatible journal in place.");
            using var database = DatabaseSource.Sqlite(original).CreateConnection();
            database.Open();
            using var query = database.CreateCommand();
            query.CommandText = "PRAGMA auto_vacuum";
            Require(Convert.ToInt64(query.ExecuteScalar()) == 2, "The journal cannot reclaim pages incrementally.");
            query.CommandText = "SELECT count(DISTINCT run_id) FROM connections";
            Require(Convert.ToInt64(query.ExecuteScalar()) == count, "The journal did not retain each replay.");
        }
        checks.Add("The collector replaces the default journal in place and appends subsequent captures");
    }

}
