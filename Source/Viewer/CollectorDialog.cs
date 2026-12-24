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
    private readonly NumericUpDown ldapSpyPid = new()
    {
        Anchor = AnchorStyles.Left, AutoSize = true, Maximum = uint.MaxValue, AccessibleName = "LDAP Spy PID"
    };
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
    private readonly Label note = new() { AutoSize = true, UseMnemonic = false };
    private readonly Label message = new() { AutoSize = true, UseMnemonic = false };
    private readonly TextBox command = new()
    {
        AutoSize = false,
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Vertical,
        AccessibleName = "Collector Command Line"
    };
    private readonly CommandButton start = new() { Text = "&Start Collector", AutoSize = true };
    private readonly ToolTip hints;
    private readonly Label durationLabel;
    private readonly Label keyLabel;
    private readonly TableLayoutPanel fields;
    private readonly TableLayoutPanel checks;
    private readonly TableLayoutPanel limitsTable;
    private readonly string collector;
    private readonly string? defaultJournal;
    private bool synchronizing;
    private bool checkingJournal;
    private string? journalError;
    private long? replaceSchema;
    public CollectorOptions? Options { get; private set; }

    public CollectorDialog(string journalPath, string collector, string? defaultJournal = null)
    {
        this.collector = collector;
        this.defaultJournal = defaultJournal;
        Text = "Launch Collector";
        UiLayout.ConfigureDialog(this, 680);
        hints = UiLayout.DialogHints(this);
        fields = UiLayout.DialogFields(16);
        fields.Dock = DockStyle.Top;
        mode.Items.AddRange(["Live Capture", "Replay a Capture File"]);
        traffic.Items.AddRange(["Network and Same-Host Traffic", "Network Only", "Same-Host Traffic Only"]);
        mode.SelectedIndex = traffic.SelectedIndex = 0;
        mode.AutoFitItems();
        traffic.AutoFitItems();

        // Keep the source, live duration and journal together.
        var source = new TableLayoutPanel { AutoSize = true, ColumnCount = 3 };
        source.StretchColumns(0);
        mode.Anchor = AnchorStyles.Left;
        mode.Margin = Padding.Empty;
        source.Controls.Add(mode, 0, 0);
        durationLabel = hints.FieldLabel("&Duration (Seconds)", duration,
            "Stop live collection after this many seconds. Set to 0 to run until you press Ctrl+C in the collector.");
        durationLabel.Margin = new Padding(12, 0, 8, 0);
        duration.Margin = Padding.Empty;
        source.Controls.Add(durationLabel, 1, 0);
        source.Controls.Add(duration, 2, 0);
        fields.AddField("&Mode", mode, 0, hints,
            "Capture traffic on this computer or replay a saved packet capture. Replay ends at the end of the file.",
            source);
        var journalRow = UiLayout.FilePicker(this, journal, hints,
            "Choose a new journal file or append to an existing journal.", () => new SaveFileDialog
        {
            Title = "Choose the Capture Journal",
            Filter = UiLayout.DatabaseFilter,
            OverwritePrompt = false,
            CheckPathExists = true
        });
        fields.AddField("&Journal", journal, 1, hints,
            "Write observations to a new or existing SQLite journal. The viewer opens it as collection starts.",
            journalRow);
        var captureRow = UiLayout.FilePicker(this, capture, hints,
            "Select an existing .pcap or .pcapng file for replay.", () => new OpenFileDialog
        {
            Title = "Choose a Capture to Replay",
            Filter = "Packet Captures|*.pcap;*.pcapng|All Files|*.*"
        });
        fields.AddField("Capture &File", capture, 2, hints,
            "Read packets from a .pcap or .pcapng file. Live process attribution is unavailable during replay.",
            captureRow);
        fields.AddField("&Traffic", traffic, 3, hints,
            "Choose network traffic, same-host traffic or both for live packet capture. " +
            "Same-host capture uses the bundled driver. Endpoint-only collection skips packets.");
        traffic.Anchor = AnchorStyles.Left;

        // Keep the checkboxes under the pointer as the optional fields expand below them.
        fields.AddWide(UiLayout.Heading(this, "What to Collect"), 4);
        checks = new TableLayoutPanel
        {
            AutoSize = true, ColumnCount = 2, Dock = DockStyle.Fill, Margin = Padding.Empty
        };
        checks.StretchColumns(0, 1);
        var boxes = new[] { schannel, endpoint, processes, classify, http, spy };
        for (var index = 0; index < boxes.Length; ++index)
        {
            var box = boxes[index];
            box.AutoSize = true;
            box.Margin = new Padding(0, 3, 12, 3);
            checks.Controls.Add(box, index % 2, index / 2);
        }
        fields.AddWide(checks, 5);
        var decoded = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, Dock = DockStyle.Fill };
        decoded.StretchColumns(0, 1);
        decoded.Margin = Padding.Empty;
        credentials.AutoSize = true;
        credentials.Margin = new Padding(0, 3, 12, 3);
        decoded.Controls.Add(credentials, 0, 0);
        var body = UiLayout.DialogFields(1);
        body.AddField("&Body Limit (KiB)", bodyKilobytes, 0, hints,
            "Keep up to this much of each request and response body. Set to 0 to keep headers only.");
        decoded.Controls.Add(body, 1, 0);
        fields.AddWide(decoded, 6);
        var keyRow = UiLayout.FilePicker(this, keyLog, hints,
            "Choose the TLS key log exported by the application that produced this traffic.", () => new OpenFileDialog
        {
            Title = "Choose the TLS Key Log",
            Filter = "Key Logs|*.log;*.txt|All Files|*.*",
            CheckFileExists = !Live
        });
        keyLabel = hints.FieldLabel("&Key Log", keyLog, LiveKeyHint);
        fields.Controls.Add(keyLabel, 0, 7);
        keyRow.Margin = Padding.Empty;
        fields.Controls.Add(keyRow, 1, 7);
        target.Margin = new Padding(0, 3, 0, 3);
        fields.Controls.Add(target, 1, 8);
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

        fields.AddField("&LDAP Spy PID", ldapSpyPid, 9, hints,
            "Trace one Windows LDAP client process. Use its PID from Task Manager. Set to 0 to turn LDAP Spy off.");

        // Pair each store's age and size limits, separate from the live capture budget.
        fields.AddWide(UiLayout.Heading(this, "Capture and Storage Limits"), 10);
        limitsTable = new TableLayoutPanel
        {
            AutoSize = true, ColumnCount = 4, Dock = DockStyle.Fill, Margin = Padding.Empty
        };
        limitsTable.StretchColumns(1, 3);
        var position = 0;
        foreach (var (caption, value, hint) in new[]
        {
            ("Max Connections", flows, "Maximum connections tracked at once during live capture. " +
                "A higher limit can use more memory."),
            ("Buffer (MiB)", buffer, "Memory budget for reassembling packets during live capture. " +
                "A small buffer can leave exchanges incomplete."),
            ("Keep Metadata (Days)", retentionDays, "Keep completed observations for this many days. " +
                "Set to 0 to disable age cleanup. The journal size target still applies."),
            ("Journal Size (MiB)", retentionMegabytes, "Target size of the metadata journal. Cleanup removes older " +
                "eligible records first. Set to 0 to disable size cleanup."),
            ("Keep Decoded (Days)", spyDays, "Keep decoded HTTP Spy messages for this many days. " +
                "Set to 0 to disable age cleanup. The decoded store size target still applies."),
            ("Decoded Store (MiB)", spyMegabytes, "Target size of the separate HTTP Spy message store. " +
                "Set to 0 to disable size cleanup. The age limit still applies.")
        })
        {
            var label = hints.FieldLabel(caption, value, hint);
            label.Margin = new Padding(position % 2 * 12, 4, 8, 4);
            limitsTable.Controls.Add(label, position % 2 * 2, position / 2);
            limitsTable.Controls.Add(value, position % 2 * 2 + 1, position / 2);
            ++position;
        }
        fields.AddWide(limitsTable, 11);
        fields.AddField("Command", command, 12, hints,
            "Preview the collector command with the current options. Select text and press Ctrl+C to copy it. " +
            "The viewer launches any target application separately.");
        note.Margin = new Padding(0, 6, 0, 3);
        fields.AddWide(note, 13);
        message.Margin = new Padding(0, 3, 0, 3);
        fields.AddWide(message, 14);
        var buttons = UiLayout.DialogButtons(out var cancel, start);
        fields.AddWide(buttons, 15);
        Controls.Add(fields);
        AcceptButton = start;
        CancelButton = cancel;
        UiLayout.TrackTextMetrics(this, () =>
        {
            // Wrap the notice across the form and reserve three lines for the command.
            note.MaximumSize = message.MaximumSize = new Size(MinimumSize.Width - LogicalToDeviceUnits(60), 0);
            command.Height = Font.Height * 3 + LogicalToDeviceUnits(8);
        });

        // Explain dependencies even when the option itself cannot receive mouse input.
        hints.ExplainDisabled(fields);
        hints.ExplainDisabled(checks);
        hints.ExplainDisabled(buttons);
        hints.SetHints(
            (target, "Choose an application to start after capture is ready. It must support SSLKEYLOGFILE. " +
                "Close existing instances first. A blank key log path is filled in automatically."),
            (processes, "Identify the local process behind each live connection when Windows reports an owner."),
            (schannel, "Record Schannel, CAPI2 and SMB over QUIC client events from Windows. " +
                "Select Endpoint Events Only to skip packet capture."),
            (http, "Record HTTP request metadata. Clearing this still retains authentication and tunnel evidence."),
            (endpoint, "Select Collect Schannel Events or enter an LDAP Spy PID. " +
                "Endpoint-only collection skips packets and cannot decode web traffic."),
            (classify, "Flag unknown TCP or UDP traffic as possibly encrypted when its contents look random. " +
                "This is an estimate."),
            (credentials, "Keep cookies, Authorization headers and API or CSRF tokens unmasked. " +
                "Their values will appear in the decoded store and HAR exports. Leave this off to mask them."),
            (start, "Start the collector in its own window and open the journal. Correct any error shown here first."),
            (cancel, "Close without starting the collector or launching a target application."));
        mode.SelectedIndexChanged += (_, _) => UpdateModeHints();
        UpdateModeHints();
        journal.Text = journalPath;
        journal.TextChanged += async (_, _) =>
        {
            journalError = null;
            replaceSchema = null;
            if (!checkingJournal && IsDefaultJournal)
                await CheckJournalAsync(starting: false);
        };
        foreach (var control in new Control[] { mode, journal, capture, keyLog, traffic, duration, processes, schannel,
            http, endpoint, classify, spy, credentials, ldapSpyPid, bodyKilobytes, spyDays, spyMegabytes, retentionDays,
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
        if (IsDefaultJournal)
            Shown += async (_, _) => await CheckJournalAsync(starting: false);
        start.Click += async (_, _) => await CheckJournalAsync(starting: true);
        Synchronize();
    }

    private async Task CheckJournalAsync(bool starting)
    {
        // Recheck on Start so the collector receives the schema of the selected journal.
        var path = journal.Text.Trim();
        checkingJournal = true;
        Synchronize();
        try
        {
            var version = await Task.Run(() => CollectorLauncher.JournalVersion(path));
            if (IsDisposed || path != journal.Text.Trim())
                return;
            replaceSchema = null;
            if (version.HasValue && version != DatabaseSource.CollectorSchemaVersion)
            {
                if (version > 0 && IsDefaultJournal)
                    replaceSchema = version;
                else
                    journalError = $"{Path.GetFileName(path)} uses schema {version}. " +
                        $"Choose a new journal or one with schema {DatabaseSource.CollectorSchemaVersion}.";
            }
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            DbException or ArgumentException or NotSupportedException)
        {
            if (!IsDisposed && path == journal.Text.Trim())
                journalError = "Cannot use this journal. " + error.Message;
        }
        finally
        {
            checkingJournal = false;
            if (!IsDisposed)
                Synchronize();
        }
        if (starting && !IsDisposed && path == journal.Text.Trim() && start.Enabled)
        {
            Options = Gather();
            DialogResult = DialogResult.OK;
        }
    }

    private const string LiveKeyHint = "Read a growing TLS key log to decode HTTP/2 or HTTP/3 passively. " +
        "Leaving this blank enables HTTPS interception with a temporary root certificate.";

    private void UpdateModeHints()
    {
        var keyHint = Live ? LiveKeyHint : "Choose an existing TLS key log that matches the capture. " +
            "Without a key log, only cleartext HTTP can be decoded.";
        hints.SetHints((keyLabel, keyHint), (keyLog, keyHint),
            (spy, Live ? "Save decoded requests and responses in a separate administrator-only store. " +
                "Without a key log, this temporarily intercepts outbound HTTPS. Requires packet capture." :
                "Save decoded requests and responses from the capture. HTTPS requires the matching TLS key log."));
    }

    private static NumericUpDown Number(int minimum, int maximum, int value) => new()
    {
        Anchor = AnchorStyles.Left,
        Minimum = minimum,
        Maximum = maximum,
        Value = value,
        AutoSize = true,
        ThousandsSeparator = true
    };

    private bool IsDefaultJournal => journal.Text.Trim().Equals(defaultJournal, StringComparison.OrdinalIgnoreCase);
    private bool Live => mode.SelectedIndex == 0;
    private bool EndpointOnly => Live && endpoint.Checked;
    private bool Decode => spy.Checked && !EndpointOnly;

    // Omit hidden packet settings without losing choices when switching back to live capture.
    private CollectorOptions Gather() => new()
    {
        Live = Live,
        Journal = journal.Text.Trim(),
        ReplaceSchema = replaceSchema,
        Replay = Live ? "" : capture.Text.Trim(),
        KeyLog = Decode ? keyLog.Text.Trim() : "",
        TargetApp = Live && Decode && keyLog.Text.Trim().Length > 0 ? targetApp : "",
        Traffic = Live && !EndpointOnly ? (CollectorTraffic)traffic.SelectedIndex : CollectorTraffic.Combined,
        DurationSeconds = (int)duration.Value,
        Processes = processes.Checked,
        Http = EndpointOnly || http.Checked,
        ClassifyRaw = !EndpointOnly && classify.Checked,
        Schannel = Live && schannel.Checked,
        LdapSpyPid = Live ? (uint)ldapSpyPid.Value : 0,
        EndpointOnly = EndpointOnly,
        HttpSpy = Decode,
        Credentials = credentials.Checked && Decode,
        BodyKilobytes = (int)bodyKilobytes.Value,
        HttpSpyDays = (int)spyDays.Value,
        HttpSpyMegabytes = (int)spyMegabytes.Value,
        RetentionDays = (int)retentionDays.Value,
        RetentionMegabytes = (int)retentionMegabytes.Value,
        MaxFlows = EndpointOnly ? CollectorOptions.DefaultMaxFlows : (int)flows.Value,
        BufferMegabytes = EndpointOnly ? CollectorOptions.DefaultBufferMegabytes : (int)buffer.Value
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
            if (!schannel.Checked && ldapSpyPid.Value == 0)
                endpoint.Checked = false;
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
                case 3: control.Visible = live; break;
                case 6 or 7: control.Visible = options.HttpSpy; break;
                case 9: control.Visible = live; break;
            }
        durationLabel.Visible = duration.Visible = live;
        processes.Visible = schannel.Visible = endpoint.Visible = live;
        checks.SetColumn(classify, live ? 1 : 0);
        endpoint.Enabled = schannel.Checked || options.LdapSpyPid != 0;
        traffic.Enabled = spy.Enabled = !options.EndpointOnly;
        classify.Visible = http.Visible = spy.Visible = !options.EndpointOnly;
        target.Visible = live && options.HttpSpy;
        foreach (Control control in limitsTable.Controls)
            switch (limitsTable.GetRow(control))
            {
                case 0: control.Visible = live && !options.EndpointOnly; break;
                case 2: control.Visible = options.HttpSpy; break;
            }

        // Keep validation, the preview and the capture notice in sync with the displayed choices.
        var problem = journalError ?? options.Validate();
        message.ForeColor = problem is null ? UiTheme.Foreground : UiTheme.Error;
        message.Text = problem ?? (checkingJournal ? "Checking journal…" : options.ReplaceSchema is { } version ?
            $"Starting collection will overwrite {Path.GetFileName(options.Journal)} (schema {version}) " +
            "and permanently delete its existing captures." : "");
        message.Visible = message.Text.Length > 0;
        start.Enabled = !checkingJournal && problem is null;
        command.Text = options.CommandLine(collector);
        note.Text = (live && !CollectorLauncher.Elevated() ? "Live capture requires administrator approval. " : "") +
            (options.HttpSpy && live && options.KeyLog.Length > 0 ? "HTTP Spy reads the growing key log. " +
                (options.TargetApp.Length > 0 ? $"Starts {Path.GetFileName(options.TargetApp)} with SSLKEYLOGFILE. " +
                    "Close existing instances first. " : "") :
            options.HttpSpy && live ? "HTTP Spy installs a temporary root certificate and routes outbound HTTPS " +
                "through the collector. Only administrators can read decoded traffic. " : "") +
            "Press Ctrl+C in the collector window to stop.";
    }
}
