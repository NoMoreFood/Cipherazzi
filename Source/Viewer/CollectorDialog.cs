namespace Cipherazzi.Viewer;

// Chooses how to run the collector: live capture or the replay of a saved capture, and what it should record.
internal sealed class CollectorDialog : Form
{
    private readonly ChoiceBox mode = new()
    {
        AutoSize = true,
        AccessibleName = "Collector Mode"
    };
    private readonly InputTextBox journal = new() { AccessibleName = "Journal File" };
    private readonly InputTextBox capture = new() { AccessibleName = "Capture File to Replay" };
    private readonly InputTextBox keyLog = new() { AccessibleName = "TLS Key Log" };
    private readonly CommandButton target = new() { Text = "Launch Target App With Key Log…", AutoSize = true };
    private string targetApp = "";
    private readonly ChoiceBox traffic = new()
    {
        AutoSize = true,
        AccessibleName = "Traffic to Capture"
    };
    private readonly NumericUpDown duration = Number(0, CollectorOptions.MaximumDurationSeconds, 0);
    private readonly OptionCheckBox processes = new() { Text = "Attribute Connections to &Processes", Checked = true };
    private readonly OptionCheckBox schannel = new() { Text = "Collect Schannel E&vents" };
    private readonly OptionCheckBox http = new() { Text = "Monitor &HTTP Metadata", Checked = true };
    private readonly OptionCheckBox endpoint = new() { Text = "&Endpoint Events Only" };
    private readonly OptionCheckBox classify = new() { Text = "&Classify Unknown Traffic" };
    private readonly OptionCheckBox spy = new() { Text = "Decode &Web Traffic (HTTP Spy)" };
    private readonly OptionCheckBox credentials = new() { Text = "Keep Cookies and C&redentials" };
    private readonly NumericUpDown bodyKilobytes = Number(0, CollectorOptions.MaximumBodyKilobytes,
        CollectorOptions.DefaultBodyKilobytes);
    private readonly NumericUpDown spyDays = Number(0, CollectorOptions.MaximumRetentionDays,
        CollectorOptions.DefaultHttpSpyDays);
    private readonly NumericUpDown spyMegabytes = Number(0, CollectorOptions.MaximumRetentionMegabytes,
        CollectorOptions.DefaultHttpSpyMegabytes);
    private readonly NumericUpDown retentionDays = Number(0, CollectorOptions.MaximumRetentionDays,
        CollectorOptions.DefaultRetentionDays);
    private readonly NumericUpDown retentionMegabytes = Number(0, CollectorOptions.MaximumRetentionMegabytes,
        CollectorOptions.DefaultRetentionMegabytes);
    private readonly NumericUpDown flows = Number(1, CollectorOptions.MaximumFlows, CollectorOptions.DefaultMaxFlows);
    private readonly NumericUpDown buffer = Number(1, CollectorOptions.MaximumBufferMegabytes,
        CollectorOptions.DefaultBufferMegabytes);
    private readonly Label note = new() { AutoSize = true, MaximumSize = new Size(620, 0), UseMnemonic = false };
    private readonly Label message = new() { AutoSize = true, MaximumSize = new Size(620, 0), UseMnemonic = false };
    private readonly TextBox command = new()
    {
        AutoSize = false,
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Vertical,
        AccessibleName = "Collector Command Line"
    };
    private readonly CommandButton start = new() { Text = "&Start Collector", AutoSize = true };
    private readonly ToolTip hints = new() { AutoPopDelay = UiTheme.ToolTipAutoPopDelayMs };
    private readonly TableLayoutPanel fields;
    private readonly TableLayoutPanel checks;
    private readonly TableLayoutPanel limitsTable;
    private readonly string collector;
    private bool synchronizing;
    public CollectorOptions? Options { get; private set; }

    public CollectorDialog(string? connectedJournal, string collector)
    {
        this.collector = collector;
        Text = "Launch Collector";
        UiLayout.ConfigureDialog(this, 680);
        fields = UiLayout.DialogFields(13);
        mode.Items.AddRange(["Live Capture", "Replay a Capture File"]);
        traffic.Items.AddRange(["Network and Same-Host Traffic", "Network Only", "Same-Host Traffic Only"]);
        mode.SelectedIndex = traffic.SelectedIndex = 0;
        fields.AddField("&Mode", mode, 0);
        var journalRow = UiLayout.FilePicker(this, journal, () => new SaveFileDialog
        {
            Title = "Choose the Capture Journal",
            Filter = UiLayout.DatabaseFilter,
            OverwritePrompt = false,
            CheckPathExists = true
        });
        fields.AddField("&Journal", journalRow, 1);
        var captureRow = UiLayout.FilePicker(this, capture, () => new OpenFileDialog
        {
            Title = "Choose a Capture to Replay",
            Filter = "Packet Captures|*.pcap;*.pcapng|All Files|*.*"
        });
        fields.AddField("Capture &File", captureRow, 2);
        fields.AddField("&Traffic", traffic, 3);
        fields.AddField("&Duration (Seconds)", duration, 4);

        // Keep the checkboxes under the pointer as the optional fields expand below them.
        checks = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            Anchor = AnchorStyles.Left,
            Margin = Padding.Empty
        };
        checks.StretchColumns(0, 1);
        var boxes = new[] { processes, schannel, http, endpoint, classify, spy, null, credentials };
        for (var index = 0; index < boxes.Length; ++index)
            if (boxes[index] is { } box)
            {
                box.AutoSize = true;
                box.Margin = new Padding(0, 3, 12, 3);
                checks.Controls.Add(box, index % 2, index / 2);
            }
        fields.Controls.Add(checks, 0, 5);
        fields.SetColumnSpan(checks, 2);
        var keyRow = UiLayout.FilePicker(this, keyLog, () => new OpenFileDialog
        {
            Title = "Choose the TLS Key Log",
            Filter = "Key Logs|*.log;*.txt|All Files|*.*",
            CheckFileExists = false
        });
        fields.AddField("&Key Log", keyRow, 6);
        fields.Controls.Add(target, 0, 7);
        fields.SetColumnSpan(target, 2);
        target.Click += (_, _) =>
        {
            using var dialog = new OpenFileDialog
            {
                Title = "Choose the Target Application",
                Filter = "Applications|*.exe"
            };
            if (dialog.ShowDialog(this) != DialogResult.OK)
                return;
            targetApp = dialog.FileName;
            if (keyLog.Text.Trim().Length == 0)
                keyLog.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Cipherazzi", "KeyLogs", Guid.NewGuid().ToString("N") + ".log");
            Synchronize();
        };

        // Each row applies as a unit, so hidden rows collapse without moving controls between cells.
        limitsTable = new TableLayoutPanel
        {
            AutoSize = true,
            ColumnCount = 4,
            Dock = DockStyle.Fill,
            Margin = Padding.Empty
        };
        limitsTable.StretchColumns(1, 3);
        var position = 0;
        foreach (var (caption, value) in new[]
        {
            ("Keep Metadata (Days)", retentionDays), ("Journal Size (MB)", retentionMegabytes),
            ("Max Connections", flows), ("Buffer (MB)", buffer),
            ("Body Limit (KB)", bodyKilobytes), ("Keep Decoded (Days)", spyDays),
            ("Decoded Store (MB)", spyMegabytes)
        })
        {
            var label = new Label { Text = caption, AutoSize = true, Anchor = AnchorStyles.Left };
            label.Margin = new Padding(position % 2 * 12, 4, 8, 4);
            value.Anchor = AnchorStyles.Left;
            limitsTable.Controls.Add(label, position % 2 * 2, position / 2);
            limitsTable.Controls.Add(value, position % 2 * 2 + 1, position / 2);
            ++position;
        }
        fields.Controls.Add(limitsTable, 0, 8);
        fields.SetColumnSpan(limitsTable, 2);
        fields.Controls.Add(note, 0, 9);
        fields.SetColumnSpan(note, 2);
        note.Margin = new Padding(0, 6, 0, 3);
        fields.Controls.Add(message, 0, 10);
        fields.SetColumnSpan(message, 2);
        message.Margin = new Padding(0, 3, 0, 3);
        fields.AddField("Command", command, 11);
        var buttons = UiLayout.DialogButtons(out var cancel, start);
        fields.Controls.Add(buttons, 0, 12);
        fields.SetColumnSpan(buttons, 2);
        Controls.Add(fields);
        AcceptButton = start;
        CancelButton = cancel;
        FitCommand();

        // Explain each choice and expose the same guidance to assistive tools.
        hints.SetHints(
            (mode, "Capture live traffic on this computer, or decode a packet capture that was saved earlier."),
            (journal, "The journal the collector writes. The viewer opens it while collection runs."),
            (capture, "A .pcap or .pcapng packet capture to analyze instead of live traffic."),
            (keyLog, "TLS secrets exported by the captured applications, including HTTP/2 and HTTP/3 over QUIC. " +
                "Live capture tails this file and preserves the application's TLS connection. " +
                "Leave empty for interception."),
            (target, "Start a new application with SSLKEYLOGFILE after capture is ready. Close existing instances " +
                "first. The application must support exporting TLS secrets."),
            (traffic, "Choose which live traffic to capture; same-host traffic uses the packaged signed driver."),
            (duration, "Stop collecting after this many seconds; 0 runs until you stop the collector."),
            (processes, "Name the local process behind each connection when it can be determined."),
            (schannel, "Also record Windows Schannel and CAPI2 events from this computer's applications."),
            (http, "Record HTTP request metadata along with authentication and tunnel evidence."),
            (endpoint, "Collect only endpoint events, with no packet capture."),
            (classify, "Flag high-entropy traffic of unknown type as possibly encrypted."),
            (spy, "Read HTTP and HTTPS requests and responses into a store only administrators can open."),
            (credentials, "Cookies, Authorization, and API or CSRF token headers are masked by default. Keep their real " +
                "values; they then appear in the store and in HAR exports."));
        journal.Text = connectedJournal ?? Path.Combine(Environment.GetFolderPath(
            Environment.SpecialFolder.CommonApplicationData), "Cipherazzi", "capture.db");
        foreach (var control in new Control[] { mode, journal, capture, keyLog, traffic, duration, processes, schannel,
            http, endpoint, classify, spy, credentials, bodyKilobytes, spyDays, spyMegabytes, retentionDays,
            retentionMegabytes, flows, buffer })
        {
            if (control is TextBox text)
                text.TextChanged += (_, _) => Synchronize();
            else if (control is CheckBox check)
                check.CheckedChanged += (_, _) => Synchronize();
            else if (control is ComboBox choice)
                choice.SelectedIndexChanged += (_, _) => Synchronize();
            else if (control is NumericUpDown number)
                number.ValueChanged += (_, _) => Synchronize();
        }
        start.Click += (_, _) =>
        {
            Options = Gather();
            DialogResult = DialogResult.OK;
        };
        Synchronize();
    }

    private static NumericUpDown Number(int minimum, int maximum, int value) => new()
    {
        Minimum = minimum,
        Maximum = maximum,
        Value = value,
        AutoSize = true,
        ThousandsSeparator = true
    };

    private bool Live => mode.SelectedIndex == 0;

    private CollectorOptions Gather() => new()
    {
        Live = Live,
        Journal = journal.Text.Trim(),
        Replay = Live ? "" : capture.Text.Trim(),
        KeyLog = spy.Checked && !(Live && endpoint.Checked) ? keyLog.Text.Trim() : "",
        TargetApp = Live && spy.Checked && !endpoint.Checked && keyLog.Text.Trim().Length > 0 ? targetApp : "",
        Traffic = (CollectorTraffic)traffic.SelectedIndex,
        DurationSeconds = (int)duration.Value,
        Processes = processes.Checked,
        Http = http.Checked,
        ClassifyRaw = classify.Checked,
        Schannel = Live && schannel.Checked,
        EndpointOnly = Live && endpoint.Checked,
        HttpSpy = spy.Checked && !(Live && endpoint.Checked),
        Credentials = credentials.Checked && spy.Checked && !(Live && endpoint.Checked),
        BodyKilobytes = (int)bodyKilobytes.Value,
        HttpSpyDays = (int)spyDays.Value,
        HttpSpyMegabytes = (int)spyMegabytes.Value,
        RetentionDays = (int)retentionDays.Value,
        RetentionMegabytes = (int)retentionMegabytes.Value,
        MaxFlows = (int)flows.Value,
        BufferMegabytes = (int)buffer.Value
    };

    // Show only the choices that apply, and keep the command line and Start button in step with them.
    private void Synchronize()
    {
        if (synchronizing)
            return;

        // Measure each nested table once its rows are ready, then let the dialog resize to the final layout.
        synchronizing = true;
        SuspendLayout();
        fields.SuspendLayout();
        checks.SuspendLayout();
        limitsTable.SuspendLayout();
        try
        {
            if (!schannel.Checked)
                endpoint.Checked = false;
            if (Live && endpoint.Checked)
                traffic.SelectedIndex = 0;
            ApplyOptions(Gather());
        }
        finally
        {
            limitsTable.ResumeLayout();
            checks.ResumeLayout();
            fields.ResumeLayout();
            ResumeLayout();
            synchronizing = false;
        }
    }

    private void ApplyOptions(CollectorOptions options)
    {
        var live = options.Live;
        foreach (Control control in fields.Controls)
            switch (fields.GetRow(control))
            {
                case 2: control.Visible = !live; break;
                case 3 or 4: control.Visible = live; break;
                case 6: control.Visible = options.HttpSpy; break;
            }
        processes.Visible = schannel.Visible = endpoint.Visible = live;
        endpoint.Enabled = schannel.Checked;
        traffic.Enabled = spy.Enabled = !options.EndpointOnly;
        credentials.Enabled = options.HttpSpy;
        target.Visible = live && options.HttpSpy;
        foreach (Control control in limitsTable.Controls)
            switch (limitsTable.GetRow(control))
            {
                case 1: control.Visible = live; break;
                case 2 or 3: control.Visible = options.HttpSpy; break;
            }

        // Keep validation, the preview and the capture notice in sync with the displayed choices.
        var problem = options.Validate();
        message.ForeColor = UiTheme.Error;
        message.Text = problem ?? "";
        message.Visible = problem is not null;
        start.Enabled = problem is null;
        command.Text = options.CommandLine(collector);
        note.Text = (live && !CollectorLauncher.Elevated() ? "Live capture asks for administrator approval. " : "") +
            (options.HttpSpy && live && options.KeyLog.Length > 0 ? "Passive HTTP Spy reads the growing key log. " +
                (options.TargetApp.Length > 0 ? $"Starts {Path.GetFileName(options.TargetApp)} with SSLKEYLOGFILE; " +
                    "close existing instances first. " : "") :
            options.HttpSpy && live ? "HTTP Spy installs a temporary root certificate and routes this computer's " +
                "outbound HTTPS through the collector while it runs; decoded traffic is readable only by " +
                "administrators. " : "") + "The collector runs in its own window; press Ctrl+C there to stop it.";
    }

    // Reserve three lines in the table layout, including when the system font matches the dialog font.
    private void FitCommand() => command.Height = Font.Height * 3 + 8 * DeviceDpi / UiTheme.DefaultDpi;

    protected override void OnFontChanged(EventArgs e)
    {
        base.OnFontChanged(e);
        FitCommand();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            hints.Dispose();
        base.Dispose(disposing);
    }
}
