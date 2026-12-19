using static Cipherazzi.UiTests.Program;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Cipherazzi.Data;
using Cipherazzi.Viewer;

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
            CheckDialog(collector, fixtures, output, checks);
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
                        Require(Descendants(opened).OfType<Label>().Any(label => label.Text == initial.FilePath),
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

    private static async Task CheckConnected(Form window, string journal)
    {
        var controls = Descendants(window).ToList();
        var grid = controls.OfType<DataGridView>().Single(control => control.Name == "ConnectionsGrid");
        var live = controls.OfType<CheckBox>().Single(control => control.Text == "&Live");
        await Until(() => grid.RowCount > 0 && controls.OfType<Label>().Any(label => label.Text == journal),
            () => $"Expected observations from {journal}.");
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
        using (var process = CollectorLauncher.Start(options, collector, visible: false))
        {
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

        // A collector that fails must report its exit code to whoever started it.
        var damaged = Path.Combine(folder, "damaged.pcap");
        File.WriteAllText(damaged, "this is not a packet capture");
        using (var process = CollectorLauncher.Start(options with { Journal = Path.Combine(folder, "failed.db"),
            Replay = damaged, KeyLog = "", HttpSpy = false }, collector, visible: false))
        {
            Require(process.WaitForExit(60000) && process.ExitCode != 0, "A failed replay reported success.");
        }
        checks.Add("A collector that fails reports a failing exit code");
        return options.Journal;
    }

    private static void CheckDialog(string collector, string fixtures, string output, List<string> checks)
    {
        using var dialog = new CollectorDialog(null, collector)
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
        var processes = Find<CheckBox>(control => control.Text == "Attribute Connections to &Processes");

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
        journal.Text = Path.Combine(output, "dialog.db");
        Require(start.Enabled && !capture.Visible && processes.Visible && command.Text.Contains("dialog.db") &&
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
        Require(dialog.Options is { Live: false, HttpSpy: true } chosen &&
            chosen.KeyLog == Path.Combine(fixtures, "secrets.log"), "Start did not return the chosen options.");
        checks.Add("The launch dialog shows only the choices that apply and explains what blocks Start");
    }

}
